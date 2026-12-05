#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""check.py's machine_args (12.11, image h2: storage and guardian silent with QEMU_MEM above 2G): the 2 GiB machine is
unchanged, a larger one gets 35 address bits and a 1 GiB 64-bit PCI hole (SeaBIOS then keeps the NVMe's BAR0 at the
image's SPARK_NVME_BAR0), a QEMU_CPU with its own phys-bits is left alone, RAM past 29 GiB is refused.
Run: python3 -I netlog/tests/test_machine.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import check  # noqa: E402

TCG = "qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave"
HOLE = ["-global", "q35-pcihost.pci-hole64-size=1073741824"]
fails = 0


def expect(got, want, what):
    global fails
    ok = got == want
    print("%s %s%s" % ("ok  " if ok else "FAIL", what, "" if ok else ": got %r, want %r" % (got, want)))
    fails += 0 if ok else 1


expect(check.mem_bytes("2G"), 2 << 30, "2G")
expect(check.mem_bytes("2048"), 2 << 30, "2048 = MiB, as QEMU reads it")
expect(check.mem_bytes("size=12G"), 12 << 30, "size=12G")
expect(check.mem_bytes("4096M"), 4 << 30, "4096M")
for mem in ("2G", "2048", "1G", "2048M"):
    expect(check.machine_args("host", mem), ("host", []), "KVM %s: the machine of every earlier result" % mem)
    expect(check.machine_args(TCG, mem), (TCG, []), "TCG %s: unchanged" % mem)
for mem in ("3G", "4G", "8G", "12G", "29G"):
    expect(check.machine_args("host", mem), ("host,host-phys-bits-limit=35", HOLE), "KVM %s: 35 bits, 1 GiB hole" % mem)
    expect(check.machine_args(TCG, mem), (TCG + ",phys-bits=35", HOLE), "TCG %s: 35 bits, 1 GiB hole" % mem)
expect(check.machine_args("host,phys-bits=40", "12G"), ("host,phys-bits=40", []), "own phys-bits: left alone")
try:
    check.machine_args("host", "30G")
    expect("no exit", "exit 2", "30G refused")
except SystemExit as e:
    expect(e.code, 2, "30G refused (does not fit 35 address bits)")
try:
    check.mem_bytes("lots")
    expect("no exit", "exit 2", "bad size refused")
except SystemExit as e:
    expect(e.code, 2, "bad size refused")
print("FAIL %d" % fails if fails else "PASS")
sys.exit(1 if fails else 0)
