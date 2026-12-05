# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot the AMD-Vi spike image in QEMU TCG and judge the result.

Usage: python3 -I tests/amdvi/run.py <sel4_32.elf> <amdvitest.elf> <log> [timeout_s] [extra qemu args...]
Exit 0 only if the run printed "AMDVI SPIKE PASS", no "[amdvi] FAIL" lines and no kernel panic.
The machine: q35 with QEMU's AMD IOMMU (DMA remapping and interrupt remapping on) and two "edu"
devices, which do DMA to any address the test names. No host devices, no network, no sockets.
All timings are QEMU TCG emulation, not hardware.
"""
import os
import platform
import selectors
import subprocess
import sys
import time

HOST = "Apple M3" if sys.platform == "darwin" else platform.system() + " " + platform.machine()
kernel, image, log_path = sys.argv[1:4]
timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 180.0
extra = sys.argv[5:]
cpu = os.environ.get("AMDVI_QEMU_CPU", "EPYC,+svm,+npt")
iommu = os.environ.get("AMDVI_QEMU_IOMMU", "amd-iommu,intremap=on,dma-remap=on")
# 4G: the test maps a 1 GiB frame, and the only free 1 GiB-aligned gigabyte is above 4 GiB
mem = os.environ.get("AMDVI_QEMU_MEM", "4G")
cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg", "-cpu", cpu, "-m", mem, "-display", "none",
       "-vga", "none", "-nic", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
       "-device", iommu,
       "-device", "edu,addr=0x5,dma_mask=0xffffffffffffffff",
       "-device", "edu,addr=0x6,dma_mask=0xffffffffffffffff",
       "-kernel", kernel, "-initrd", image] + extra
start = time.time()
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
sel = selectors.DefaultSelector()
sel.register(proc.stdout, selectors.EVENT_READ)
buf = b""
first_line_at = None
stop_markers = (b"AMDVI SPIKE DONE", b"halting", b"Kernel panic", b"KERNEL PANIC", b"assertion failed")
reason = "timeout"
while time.time() - start < timeout:
    if proc.poll() is not None:
        reason = "qemu exited (%d)" % proc.returncode
        break
    for key, _ in sel.select(timeout=0.2):
        chunk = os.read(key.fileobj.fileno(), 65536)
        if chunk:
            buf += chunk
            if first_line_at is None and b"[amdvi] uno-vmm AMD-Vi spike" in buf:
                first_line_at = time.time() - start
    hit = [m for m in stop_markers if m in buf]
    if hit:
        reason = "marker " + hit[0].decode()
        time.sleep(0.3)
        break
wall = time.time() - start
proc.kill()
proc.wait()
try:
    rest = proc.stdout.read()
    if rest:
        buf += rest
except Exception:
    pass
text = buf.decode("utf-8", "replace")
with open(log_path, "w") as f:
    f.write("$ " + " ".join(cmd) + "\n" + text)
sys.stdout.write(text)
fails = [l for l in text.splitlines() if l.startswith("[amdvi] FAIL") or "FATAL" in l]
passes = [l for l in text.splitlines() if l.startswith("[amdvi] PASS")]
ok = "AMDVI SPIKE PASS" in text and not fails and "assert" not in text.lower()
print("\n[run] stop: %s; wall %.1f s (QEMU TCG emulation on %s, not hardware); root task up at %s s"
      % (reason, wall, HOST, "%.1f" % first_line_at if first_line_at is not None else "-"))
print("[run] %d PASS, %d FAIL -> %s" % (len(passes), len(fails), "PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
