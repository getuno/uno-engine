#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-time checks of the manager's in-program seams (docs/FFI_SEAMS_1110.md, I4 and I5).

  check-seams.py ELF SECTION DATA [--symbol NAME SIZE]...

* the section SECTION of ELF (patched later with objcopy --update-section) has exactly the size of
  DATA (what manager/sys/meta.py packed): a field added on one side only fails the build;
* each --symbol NAME has st_size SIZE in ELF's symbol table (the images table of images.S against
  `[[usize; 2]; 5]` in image.rs).
"""
import struct
import sys


def sections(elf):
    shoff, = struct.unpack_from("<Q", elf, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", elf, shoff + i * shentsize) for i in range(shnum)]
    strtab = hdrs[shstrndx]
    def name(off, tab):
        start = tab[4] + off
        return elf[start:elf.index(b"\0", start)].decode()
    return {name(h[0], strtab): h for h in hdrs}, hdrs


def symbols(elf, hdrs):
    out = {}
    for h in hdrs:
        if h[1] != 2:  # SHT_SYMTAB
            continue
        strtab = hdrs[h[6]]
        for off in range(h[4], h[4] + h[5], 24):
            st_name, _info, _other, _shndx, _value, st_size = struct.unpack_from("<IBBHQQ", elf, off)
            start = strtab[4] + st_name
            out[elf[start:elf.index(b"\0", start)].decode()] = st_size
    return out


def main(argv):
    path, section, data = argv[1:4]
    elf = open(path, "rb").read()
    if elf[:6] != b"\x7fELF\x02\x01":
        sys.exit(f"check-seams: {path} is not an ELF64 little-endian file")
    secs, hdrs = sections(elf)
    want = len(open(data, "rb").read())
    if section not in secs:
        sys.exit(f"check-seams: {path} has no section {section}")
    have = secs[section][5]
    if have != want:
        sys.exit(f"check-seams: {path} {section} is {have} bytes, {data} is {want}: "
                 f"the Rust struct and meta.py disagree")
    syms = symbols(elf, hdrs)
    rest = argv[4:]
    while rest:
        if rest[0] != "--symbol" or len(rest) < 3:
            sys.exit("usage: check-seams.py ELF SECTION DATA [--symbol NAME SIZE]...")
        name, size = rest[1], int(rest[2], 0)
        if syms.get(name) != size:
            sys.exit(f"check-seams: {path} symbol {name} has size {syms.get(name)}, expected {size}")
        rest = rest[3:]
    print(f"[check-seams] {path}: {section} {have} bytes = {data}" + (" ; symbols ok" if argv[4:] else ""))


if __name__ == "__main__":
    main(sys.argv)
