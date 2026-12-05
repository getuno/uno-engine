#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The RAM band has one source, manager/sys/ram_band.txt; every copy of it must say the same.

Copies: manager/sys/meta.py reads the file itself; the capDL initialiser's patch
(manager/patches/rust-sel4/0003-capdl-ram-band.patch) and the UEFI loader (boot/efi, once it checks the band) hold a
`const UNO_RAM_BAND: (u64, u64) = (start, end);`. A copy that differs, or a patch without one, fails the build.
With --system <m1.system>: every memory region at a fixed physical address that is not a device's lies in the band
(the same rule meta.py asserts when it renders).
"""
import argparse
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONST = re.compile(r"UNO_RAM_BAND:\s*\(u64,\s*u64\)\s*=\s*\(\s*(0x[0-9a-fA-F_]+)\s*,\s*(0x[0-9a-fA-F_]+)\s*\)")
DEVICE_MRS = ("hw_fb", "nvme_bar0", "tco_rcba_gcs")


def band_file():
    a, b = (int(x, 0) for x in (ROOT / "manager/sys/ram_band.txt").read_text().split()[:2])
    assert a < b and a % 0x200000 == 0 and b % 0x200000 == 0, f"ram_band.txt: {a:#x}..{b:#x}"
    return a, b


def consts(path, text):
    for m in CONST.finditer(text):
        yield path, tuple(int(x.replace("_", ""), 16) for x in m.groups())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--system", action="append", default=[])
    a = ap.parse_args()
    band = band_file()
    bad = []
    patch = ROOT / "manager/patches/rust-sel4/0003-capdl-ram-band.patch"
    found = list(consts(patch, "\n".join(l[1:] for l in patch.read_text().splitlines() if l.startswith("+"))))
    if not found:
        bad.append(f"{patch.relative_to(ROOT)}: no UNO_RAM_BAND")
    for rs in sorted((ROOT / "boot/efi").rglob("*.rs")) if (ROOT / "boot/efi").is_dir() else []:
        if "target" in rs.parts:
            continue
        found += consts(rs, rs.read_text())
    for path, v in found:
        if v != band:
            bad.append(f"{path.relative_to(ROOT)}: UNO_RAM_BAND {v[0]:#x}..{v[1]:#x}, ram_band.txt {band[0]:#x}..{band[1]:#x}")
    for s in a.system:
        for mr in ET.parse(s).getroot().iter("memory_region"):
            name, paddr = mr.get("name"), mr.get("phys_addr")
            if paddr is None or name in DEVICE_MRS or name.endswith("_regs"):
                continue
            base, size = int(paddr, 0), int(mr.get("size"), 0)
            if not (band[0] <= base and base + size <= band[1]):
                bad.append(f"{s}: {name} at {base:#x}+{size:#x} outside the band")
    if bad:
        print("ram-band check: FAIL\n  " + "\n  ".join(bad))
        return 1
    print(f"ram-band check: {band[0]:#x}..{band[1]:#x}, {len(found)} copies agree"
          + (f", {len(a.system)} system(s) inside" if a.system else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
