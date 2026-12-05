# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot the E2 VT-d interrupt remapping test image in QEMU and judge the result.

Usage: python3 -I tests/vtd/run.py [--stock] <sel4_32.elf> <irtest.elf> <log> [timeout_s] [extra qemu args...]

The machine: q35 with QEMU's Intel IOMMU (DMA remapping and interrupt remapping on), two "edu"
devices (DMA to any address the test names, MSI, INTx) and an NVMe controller with a small disk
image (MSI-X, its own DMA). No host devices, no network, no sockets.

VTD_QEMU     the qemu-system-x86_64 to run (default: build/qemu-vtd/install/bin/..., the QEMU with
             tests/vtd/qemu-vtd-test.patch, if it exists; else the one in PATH)
VTD_CM=1     the IOMMU in caching mode (intel-iommu,caching-mode=on): only kernels with
             KernelVTDGuestDMA (kernel-patches/vtx/0017) boot with it
VTD_ACCEL    tcg (default) or kvm. kvm: -cpu host, kernel-irqchip=split (QEMU's IOAPIC, the CPU's
             APIC in KVM); needs /dev/kvm (nested VT-x for a kernel with KernelVTX)

Exit 0 only if the run printed "VTD IR PASS", no "[vtd] FAIL" lines and no kernel panic. With
--stock (QEMU without the test patch) the checks named "compat:" and "dma-window:" are expected to
fail - stock QEMU does not block the compatibility format and gives a DMA no requester ID - and
are reported as known gaps of the emulator; every other check must pass, and those must fail (if
one passes, the patch is not what is missing). Timings are emulation, not hardware.
"""
import os
import platform
import selectors
import shutil
import subprocess
import sys
import time

args = sys.argv[1:]
stock = False
if args and args[0] == "--stock":
    stock = True
    args = args[1:]
kernel, image, log_path = args[0:3]
timeout = float(args[3]) if len(args) > 3 else 300.0
extra = args[4:]
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
patched = os.path.join(root, "build/qemu-vtd/install/bin/qemu-system-x86_64")
qemu = os.environ.get("VTD_QEMU") or (patched if os.path.exists(patched) and not stock else "qemu-system-x86_64")
accel = os.environ.get("VTD_ACCEL", "tcg")
HOST = platform.system() + " " + platform.machine()

# the NVMe disk: block 0 starts with "UNO-E2VT" (the test reads it back through the device)
disk = log_path + ".disk.img"
with open(disk, "wb") as f:
    f.write(b"UNO-E2VT" + bytes(range(256)) * 2 + b"\0" * (1024 * 1024 - 8 - 512))

if accel == "kvm":
    machine, cpu = "q35,kernel-irqchip=split", "host"
else:
    machine, cpu = "q35", os.environ.get("VTD_QEMU_CPU", "max")
cmd = [qemu, "-machine", machine, "-accel", accel, "-cpu", cpu, "-m", "2G", "-display", "none",
       "-vga", "none", "-nic", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
       "-device", "intel-iommu,intremap=on" + (",caching-mode=on" if os.environ.get("VTD_CM") == "1" else ""),
       "-device", "edu,addr=0x5,dma_mask=0xffffffffffffffff",
       "-device", "edu,addr=0x6,dma_mask=0xffffffffffffffff",
       "-drive", "file=%s,if=none,id=nv0,format=raw" % disk,
       "-device", "nvme,serial=e2vtd,drive=nv0,addr=0x7",
       "-kernel", kernel, "-initrd", image] + extra
start = time.time()
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
sel = selectors.DefaultSelector()
sel.register(proc.stdout, selectors.EVENT_READ)
buf = b""
first_line_at = None
stop_markers = (b"VTD IR DONE", b"halting", b"Kernel panic", b"KERNEL PANIC", b"assertion failed")
reason = "timeout"
while time.time() - start < timeout:
    if proc.poll() is not None:
        reason = "qemu exited (%d)" % proc.returncode
        break
    for key, _ in sel.select(timeout=0.2):
        chunk = os.read(key.fileobj.fileno(), 65536)
        if chunk:
            buf += chunk
            if first_line_at is None and b"[vtd] uno-vmm E2" in buf:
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
os.unlink(disk)
text = buf.decode("utf-8", "replace")
with open(log_path, "w") as f:
    f.write("$ " + " ".join(cmd) + "\n" + text)
sys.stdout.write(text)
lines = text.splitlines()
fails = [l for l in lines if l.startswith("[vtd] FAIL") or "FATAL" in l]
passes = [l for l in lines if l.startswith("[vtd] PASS")]
gap = lambda l: l.split(" ", 2)[2].startswith(("compat:", "dma-window:"))
done = "VTD IR DONE" in text and "assert" not in text.lower() and "FATAL" not in text
if stock:
    gaps_failed = [l for l in fails if gap(l)]
    gaps_passed = [l for l in passes if gap(l)]
    real = [l for l in fails if not gap(l)]
    # the "no unexplained records" check may see records of the gap checks: count it as a gap too
    ok = done and not real and gaps_failed and not gaps_passed
    print("\n[run] stock QEMU: %d checks failed on known emulator gaps (compat:, dma-window:), %d of them passed"
          % (len(gaps_failed), len(gaps_passed)))
else:
    ok = done and "VTD IR PASS" in text and not fails
print("[run] %s, accel %s, stop: %s; wall %.1f s (QEMU emulation on %s, not hardware); root task up at %s s"
      % (shutil.which(qemu) or qemu, accel, reason, wall, HOST,
         "%.1f" % first_line_at if first_line_at is not None else "-"))
print("[run] %d PASS, %d FAIL -> %s" % (len(passes), len(fails), "PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
