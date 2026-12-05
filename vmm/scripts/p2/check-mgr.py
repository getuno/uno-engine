#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm P2: after `make p2-mgr-run`, check the console log of the manager stand:

  1. while a VM had the device, the IOMMU refused none of its DMA (no amdvi_page_fault between the
     manager giving the device and the manager silencing it), and after each kill it refused at least one;
  2. VM C read, before writing, the tag VM A had written: the same physical device, handed over;
  3. both guests' sha256 checks passed and their interrupts came by MSI-X;
  4. the host disk image holds C's bytes at 1 MiB.

QEMU 11.1.2 traces a refused DMA as `amdvi_page_fault` (without the device; 00:07.0 is the only device
with DMA on this stand). Usage: check-mgr.py <run log> <disk image>. Exit 0 = PASS.
"""
import hashlib
import re
import sys

log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
disk = sys.argv[2]
ok = True


def fail(msg):
    global ok
    ok = False
    print("[p2] FAIL: " + msg)


ev = []
for m in re.finditer(r"amdvi_page_fault", log):
    ev.append((m.start(), "fault"))
for m in re.finditer(r"MGR\|DEV 00:07\.0 given to the VM", log):
    ev.append((m.start(), "given"))
for m in re.finditer(r"MGR\|DEV 00:07\.0 of the killed VM in slot \d+ silenced", log):
    ev.append((m.start(), "silenced"))
ev.sort()
owned = False
windows = []  # [faults while owned, faults after silence]
for _, kind in ev:
    if kind == "given":
        owned = True
        windows.append([0, 0])
    elif kind == "silenced":
        owned = False
    elif windows:
        windows[-1][0 if owned else 1] += 1
CYCLES = 10  # A, C and eight more VMs (manager/sel4/ctl: the give-and-take-back cycles)
if len(windows) != CYCLES:
    fail(f"expected the device to be given {CYCLES} times, saw {len(windows)}")
for i, (during, after) in enumerate(windows):
    vm = "AC"[i] if i < 2 else str(i)
    print(f"[p2] VM {vm}: IOMMU refusals while it had the device: {during}; after it was killed: {after}")
    if during:
        fail(f"VM {vm}: the IOMMU refused DMA while the device had its domain")
    if not after:
        fail(f"VM {vm}: no refused DMA after the kill (the doorbell must have made the device try)")

tags = re.findall(r"P2G disk ok: tag \[(UNO_P2_[0-9a-f]+)\] sha256", log)
before = re.findall(r"P2G disk before: \[([^\]]*)", log)
irqs = re.findall(r"P2G interrupts: (\d+) MSI-X vectors, queue (\d+) by MSI-X, (\d+) by INTx", log)
if len(tags) != CYCLES or len(before) != CYCLES:
    fail(f"expected {CYCLES} guests with a disk check, saw {len(tags)} ok and {len(before)} before-reads")
else:
    print(f"[p2] VM A wrote {tags[0]}; VM C found [{before[1]}] before writing {tags[1]}")
    chain = sum(1 for i in range(1, CYCLES) if len(before[i]) >= 12 and tags[i - 1].startswith(before[i]))
    print(f"[p2] hand-overs where the next VM found the previous VM's tag: {chain} of {CYCLES - 1}")
    if chain != CYCLES - 1:
        fail("a VM did not find the previous VM's bytes on the device")
if len(irqs) != CYCLES or any(int(n) < 1 or int(q) < 1 or int(x) != 0 for n, q, x in irqs):
    fail(f"interrupts not by MSI-X only: {irqs}")
else:
    print(f"[p2] interrupts by MSI-X: {irqs}")
if tags:
    with open(disk, "rb") as f:
        f.seek(1 << 20)
        got = f.read(1 << 20)
    exp = ((tags[-1] + "\n").encode() * (1048576 // (len(tags[-1]) + 1) + 1))[: 1 << 20]
    if got != exp:
        fail("the disk image does not hold the last VM's bytes at 1 MiB")
    else:
        print("[p2] host side: the bytes the last VM wrote are in the disk image")
print("[p2] manager passthrough check: " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
