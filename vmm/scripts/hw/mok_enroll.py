#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Drive MokManager (shim's mmx64.efi) in QEMU through the monitor: docs/USB_BOOT.md §4.1.

The stick made by `make usb-image-shim` is booted with the Secure Boot OVMF (Microsoft's keys, nothing of ours
enrolled). shim refuses our loader, MokManager comes up, and this script presses the keys a person would:
"Enroll key from disk" -> the stick -> uno-mok.der -> Continue -> Yes -> Reboot. MokManager draws with the
firmware's font (not ours), so the screen is not read back: every step takes a screenshot (PNG) to look at, and
the proof is the NVRAM it leaves (`virt-fw-vars -p`: MokList) and the next boot with the same --vars-file.

    mok_enroll.py --image out/usb/m1-s64-shim-usb.img --vars-file WORK/OVMF_VARS.fd --work WORK \\
        --steps 'wait 12; shot 0-menu; key down; key ret; wait 2; shot 1-volumes; ...'

Steps: `wait S`, `key NAME` (QEMU sendkey: ret, down, up, esc, spc, a..z, 0..9, ...), `shot NAME`, `type TEXT`.
QEMU runs with -no-reboot: MokManager's reboot ends it, the script then exits 0. One QEMU per user (the lock of
scripts/hw/rehearse.py). QEMU/KVM, NOT hardware.
"""
import argparse
import fcntl
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import screen  # noqa: E402
from rehearse import Monitor  # noqa: E402

OVMF_MS_CODE = "/usr/share/OVMF/OVMF_CODE_4M.ms.fd"
OVMF_MS_VARS = "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"


def say(msg):
    print("[mok] %s" % msg, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True, help="the shim stick (hw/mkusb.sh --shim)")
    ap.add_argument("--work", required=True)
    ap.add_argument("--vars-file", required=True, help="NVRAM, used in place; made from --ovmf-vars when missing")
    ap.add_argument("--ovmf-code", default=OVMF_MS_CODE)
    ap.add_argument("--ovmf-vars", default=OVMF_MS_VARS)
    ap.add_argument("--steps", required=True)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--extra", default="")
    ap.add_argument("--machine", default="q35,smm=on,max-ram-below-4g=4G")
    a = ap.parse_args()

    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("[mok] another QEMU run of this stream is active (lock %s)" % lock.name)
    os.makedirs(a.work, exist_ok=True)
    if not os.path.exists(a.vars_file):
        shutil.copy(a.ovmf_vars, a.vars_file)
        say("NVRAM %s from %s" % (a.vars_file, a.ovmf_vars))
    disk = os.path.join(a.work, "disk.img")
    shutil.copy(a.image, disk)
    mon_path = os.path.join(a.work, "mon.sock")
    serial_log = os.path.join(a.work, "serial.log")
    ppm = os.path.join(a.work, "screen.ppm")
    for f in (mon_path, serial_log, ppm):
        if os.path.exists(f):
            os.remove(f)
    # the Secure Boot OVMF builds need q35 + SMM (Makefile SB_MACHINE); the variable flash is SMM-only
    qemu = ["qemu-system-x86_64", "-machine", a.machine, "-accel", "kvm", "-cpu", "host,+vmx",
            "-global", "driver=cfi.pflash01,property=secure,value=on", "-global", "ICH9-LPC.disable_s3=1",
            "-smp", "1", "-m", "3968M", "-display", "none", "-vga", "std", "-nic", "none", "-no-reboot",
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % a.ovmf_code,
            "-drive", "if=pflash,format=raw,file=%s" % a.vars_file,
            "-drive", "file=%s,format=raw,if=none,id=disk0" % disk, "-device", "qemu-xhci,id=xhci0",
            "-device", "usb-storage,bus=xhci0.0,drive=disk0,removable=on",
            "-monitor", "unix:%s,server=on,wait=off" % mon_path, "-serial", "file:%s" % serial_log,
            "-device", "secondary-vga,vgamem_mb=32"] + a.extra.split()
    cmd = ["timeout", "-k", "5", str(a.timeout + 30)] + qemu
    say(" ".join(qemu))
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    rc = None
    try:
        mon = Monitor(mon_path, t0 + 20)
        for step in [s.strip() for s in a.steps.split(";") if s.strip()]:
            if proc.poll() is not None:
                say("QEMU exited before step '%s'" % step)
                break
            op, _, arg = step.partition(" ")
            if op == "wait":
                time.sleep(float(arg))
            elif op == "key":
                for k in arg.split():
                    mon.cmd("sendkey %s" % k)
                    time.sleep(0.3)
            elif op == "type":
                for ch in arg:
                    mon.cmd("sendkey %s" % ({" ": "spc", ".": "dot", "-": "minus", "/": "slash"}.get(ch, ch)))
                    time.sleep(0.15)
            elif op == "shot":
                if os.path.exists(ppm):
                    os.remove(ppm)
                mon.cmd("screendump %s" % ppm)
                img = None
                for _ in range(50):
                    try:
                        img = screen.read_ppm(ppm)
                        break
                    except (OSError, ValueError):
                        time.sleep(0.1)
                if img is None:
                    say("no screendump at step '%s'" % step)
                    continue
                out = os.path.join(a.work, "%s.png" % arg)
                screen.write_png(out, img)
                say("%6.1f s  %s" % (time.time() - t0, out))
            else:
                say("unknown step '%s'" % step)
        # the end: QEMU's own exit (MokManager's reboot) or ours
        deadline = t0 + a.timeout
        while proc.poll() is None and time.time() < deadline:
            time.sleep(0.5)
        rc = proc.poll()
        if rc is None:
            say("QEMU still up at %d s: quitting it" % a.timeout)
            try:
                mon.cmd("quit")
            except Exception:
                pass
            proc.wait(timeout=20)
            rc = proc.returncode
        say("QEMU exited rc %s after %.1f s; NVRAM %s" % (rc, time.time() - t0, a.vars_file))
    finally:
        if proc.poll() is None:
            proc.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
