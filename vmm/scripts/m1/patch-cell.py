#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm M1: prepare a cell image for the VM manager.

The Microkit tool sets a few libmicrokit variables in the ELF of every static protection domain
(its name and the bit masks of the channels it may use). Cells are not in the system description,
so this script does the same for a cell image at build time, and checks the layout rules the
manager's loader relies on (manager/sys/cell.ld):
  - every PT_LOAD starts on a 2 MiB boundary; exactly one is writable and it is the last;
  - .cell_config is at the very start of the writable segment;
  - the patched variables are file-backed (not .bss).
Usage: patch-cell.py <elf> --name NAME --pps MASK [--notifications MASK] [--irqs MASK]   (stdlib only, in place)
(--irqs: channels on which the manager may give the cell IRQ handlers, e.g. MSIs of a PCI device, P2)
"""
import argparse
import struct
import sys

LARGE = 1 << 21


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("--name", required=True)
    ap.add_argument("--pps", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--notifications", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--irqs", type=lambda s: int(s, 0), default=0)
    a = ap.parse_args()
    data = bytearray(open(a.elf, "rb").read())
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (2, 62):
        sys.exit("%s: not an x86_64 ELF executable" % a.elf)
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 54)
    loads = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type == 1 and p_memsz:
            loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))
    if not loads or any(v % LARGE for v, *_ in loads):
        sys.exit("%s: every loadable segment must start on a 2 MiB boundary" % a.elf)
    if [bool(f & 2) for *_, f in loads] != [False] * (len(loads) - 1) + [True]:
        sys.exit("%s: need read-only segments followed by exactly one writable segment" % a.elf)
    sections = []
    for i in range(shnum):
        sections.append(struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize))
    strtab = sections[shstrndx]

    def name_of(tab, off):
        start = tab[4] + off
        return bytes(data[start:data.index(b"\0", start)]).decode()

    cfg = [s for s in sections if name_of(strtab, s[0]) == ".cell_config"]
    if not cfg or cfg[0][3] != loads[-1][0]:
        sys.exit("%s: .cell_config must be at the start of the writable segment" % a.elf)
    symbols = {}
    for s in sections:
        if s[1] != 2:  # SHT_SYMTAB
            continue
        names = sections[s[6]]
        for off in range(s[4], s[4] + s[5], 24):
            st_name, _, _, _, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
            symbols[name_of(names, st_name)] = (st_value, st_size)

    def file_offset(sym, size):
        if sym not in symbols:
            sys.exit("%s: no symbol %s (is libmicrokit linked in?)" % (a.elf, sym))
        vaddr, st_size = symbols[sym]
        if st_size < size:
            sys.exit("%s: symbol %s is %d bytes, need %d" % (a.elf, sym, st_size, size))
        for p_vaddr, p_offset, p_filesz, _, _ in loads:
            if p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
                return p_offset + vaddr - p_vaddr
        sys.exit("%s: symbol %s is not file-backed (in .bss?)" % (a.elf, sym))

    name = a.name.encode()[:63]
    off = file_offset("microkit_name", 64)
    data[off:off + 64] = name + b"\0" * (64 - len(name))
    for sym, value in (("microkit_pps", a.pps), ("microkit_notifications", a.notifications),
                       ("microkit_irqs", a.irqs), ("microkit_ioports", 0)):
        struct.pack_into("<Q", data, file_offset(sym, 8), value)
    data[file_offset("microkit_passive", 1)] = 0
    open(a.elf, "wb").write(data)
    print("[patch-cell] %s: name '%s', pps 0x%x, notifications 0x%x; segments: %s" % (
        a.elf, a.name, a.pps, a.notifications,
        ", ".join("%s 0x%x +%d KiB (%d KiB in file)" % ("rw" if f & 2 else "ro", v, m >> 10, fs >> 10) for v, _, fs, m, f in loads)))


if __name__ == "__main__":
    main()
