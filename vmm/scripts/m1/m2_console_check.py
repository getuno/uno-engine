#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm M2: what the guest saw, checked after a run of the M2 stand (make m2-check).

The guest's agent (manager/sys/m2agent.c) prints one line per vCPU change through the guest's
printk, which may reach the console after the VMM's and the controller's lines, so the step file
does not follow these lines in order; this script reads the whole console log instead:
  - every "UNO_M2 vcpus target=N nproc=N online=0-(N-1) OK ... X2LOAD_OK cpus=N mask=2^N-1" line:
    the guest runs exactly N CPUs and a load with a checksum ran on each of them;
  - no UNO_M2 line says FAIL;
  - as many such lines as the VMM reported changes to the manager ("M2 VCPUS N applied"),
    and with the same N, in the same order (the agent confirms to the VMM only after its check);
    the very last one may be missing: the test destroys the VM right after its last change, and
    the line may still be in the guest's printk buffer.
Usage: m2_console_check.py <console.log>; prints one line, exit status 0 = PASS.
"""
import re
import sys

text = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
guest = re.findall(r"UNO_M2 vcpus target=(\d+) nproc=(\d+) online=(\S+) (OK|FAIL)[^\n]*?(X2LOAD_\w+) cpus=(\d+) mask=0x([0-9a-f]+)", text)
vmm = [int(n) for n in re.findall(r"vmm\|INFO: M2 VCPUS (\d+) applied", text)]
bad = []
for t, nproc, online, verdict, load, cpus, mask in guest:
    n = int(t)
    want_online = "0" if n == 1 else "0-%d" % (n - 1)
    if not (verdict == "OK" and int(nproc) == n and online == want_online and load == "X2LOAD_OK"
            and int(cpus) == n and int(mask, 16) == (1 << n) - 1):
        bad.append("target=%s nproc=%s online=%s %s %s cpus=%s mask=0x%s" % (t, nproc, online, verdict, load, cpus, mask))
fails = len(re.findall(r"UNO_M2[^\n]*FAIL", text))
seq_guest = [int(g[0]) for g in guest if g[3] == "OK"]
# the guest's last line may still sit in its printk buffer when the test destroys the VM
same = seq_guest == vmm or (len(seq_guest) == len(vmm) - 1 and seq_guest == vmm[:-1])
threads = re.search(r"vmm\|INFO: M2: \d+ vCPUs \(one thread each\)", text) is not None
ok = guest and not bad and fails == 0 and same and threads
print("M2 CONSOLE %s: %d guest checks (nproc, online CPUs, checksum load on every CPU), %d bad, %d FAIL lines; "
      "%d changes reported by the VMM, %s the guest's; VMM with a thread per vCPU: %s" % (
          "PASS" if ok else "FAIL", len(guest), len(bad), fails, len(vmm), "same as" if same else "NOT the same as", "yes" if threads else "NO"))
for b in bad[:10]:
    print("  bad:", b)
if not same:
    print("  guest:", seq_guest[:40], "\n  vmm:  ", vmm[:40])
sys.exit(0 if ok else 1)
