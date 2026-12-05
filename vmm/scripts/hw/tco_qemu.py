#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The chipset watchdog in QEMU (docs/TCO_WATCHDOG.md §4).

Boots a hardware variant built with M1HW_TCO=0x660:2:0xfed1c000 and M1HW_TCO_STOP_S on q35 (ICH9: TCO
version 2) with OVMF, under KVM, on the same disk as the rehearsal (rehearse.build_disk), and reads
the manager's lines on COM2 as they come:

  1. "watchdog TCO v2 at 0x660: armed … (boot)", then "… (serving)" with the run timeout R;
  2. the machine stays up while the manager reloads: "reloads stopped" comes STOP_S after serving
     began, and STOP_S >= 2 R, so without the reloads it would have reset at least twice already;
  3. after "reloads stopped, reset within R s" QEMU exits (a reset with -no-reboot) no earlier than
     R − 1.2 s minus the last reload's lead and no later than R + 3 s.

--control: the same run with the chipset's NO_REBOOT strap (-global ICH9-LPC.noreboot=true): the
manager still arms (the strap is not GCS), but the machine must NOT reset within R + 10 s: the reset
of the main run is the watchdog's, not anything else's.

PASS/FAIL on the last line; exit code 0 only for PASS.
"""
import argparse
import fcntl
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rehearse  # noqa: E402

ARMED = re.compile(r"MGR\|INFO: watchdog TCO v(\d) at (0x[0-9a-f]+): armed, reset (\d+)\.(\d) s without a reload \((boot|serving)\)")
NOT_ARMED = re.compile(r"MGR\|WARN: watchdog .*not armed: (.*)")
STOP_AFTER = re.compile(r"MGR\|INFO: watchdog test: reloads stop after (\d+) s of serving")
STOPPED = re.compile(r"MGR\|INFO: watchdog test: reloads stopped, reset within (\d+)\.(\d) s")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--variant-dir", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--control", action="store_true", help="NO_REBOOT strapped: the machine must not reset")
    ap.add_argument("--mem", default="3968M")
    ap.add_argument("--timeout", type=int, default=900, help="seconds for the whole run")
    a = ap.parse_args()

    rehearse.kvm_preflight()
    os.makedirs(a.work, exist_ok=True)
    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("[tco] another QEMU run of this stream is active (lock %s)" % lock.name)
    img, _ = rehearse.build_disk(a.variant_dir, a.work)
    vars_fd = os.path.join(a.work, "OVMF_VARS.fd")
    shutil.copy(rehearse.OVMF_VARS, vars_fd)
    com1, com2 = os.path.join(a.work, "serial.log"), os.path.join(a.work, "com2.log")
    for f in (com1, com2):
        if os.path.exists(f):
            os.remove(f)
    qemu = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-cpu", "host,+vmx", "-smp", "1",
            "-m", a.mem, "-display", "none", "-vga", "std", "-nic", "none", "-no-reboot",
            "-global", "ICH9-LPC.noreboot=%s" % ("true" if a.control else "false"),
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % rehearse.OVMF_CODE,
            "-drive", "if=pflash,format=raw,file=%s" % vars_fd,
            "-drive", "file=%s,format=raw,if=ide" % img,
            "-serial", "file:%s" % com1, "-serial", "file:%s" % com2]
    print("[tco] " + " ".join(qemu), flush=True)
    t0 = time.time()
    # 'timeout' ends QEMU even if this script is killed
    proc = subprocess.Popen(["timeout", "-k", "5", str(a.timeout + 30)] + qemu, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ev, pos, buf = {}, 0, ""
    verdict, why = None, ""

    def fail(msg):
        return "FAIL", msg

    try:
        while verdict is None:
            now = time.time()
            if os.path.exists(com2):
                with open(com2, "rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                pos += len(chunk)
                buf += chunk.decode("utf-8", "replace")
                *lines, buf = buf.split("\n")
                for l in lines:
                    l = l.strip()
                    m = ARMED.search(l)
                    if m:
                        ev[m.group(5)] = (now, int(m.group(3)) * 1000 + int(m.group(4)) * 100, m.group(2))
                        print("[tco] %6.1f s  %s" % (now - t0, l), flush=True)
                    m = NOT_ARMED.search(l)
                    if m:
                        verdict, why = fail("not armed: " + m.group(1))
                    m = STOP_AFTER.search(l)
                    if m:
                        ev["stop_after"] = int(m.group(1))
                        print("[tco] %6.1f s  %s" % (now - t0, l), flush=True)
                    m = STOPPED.search(l)
                    if m:
                        ev["stopped"] = (now, int(m.group(1)) * 1000 + int(m.group(2)) * 100)
                        print("[tco] %6.1f s  %s" % (now - t0, l), flush=True)
                    if "MGR|PANIC" in l or "MGR|FAIL" in l:
                        print("[tco] %6.1f s  %s" % (now - t0, l), flush=True)
            exited = proc.poll() is not None
            if verdict is None and exited:
                t_exit = now
                if a.control:
                    verdict, why = fail("QEMU exited (rc %s) in the control run" % proc.returncode)
                elif "stopped" not in ev:
                    verdict, why = fail("QEMU exited (rc %s) before the reloads stopped: %s" % (
                        proc.returncode, "after 'serving'" if "serving" in ev else "before serving"))
                else:
                    ts, r_ms = ev["stopped"]
                    dt = t_exit - ts
                    s_serv = ev["serving"][0]
                    served = ts - s_serv
                    lo, hi = r_ms / 1000 * 0.75 - 1.2, r_ms / 1000 + 3
                    print("[tco] serving %.1f s with reloads (timeout %.1f s), reset %.1f s after they stopped "
                          "(window %.1f..%.1f s)" % (served, r_ms / 1000, dt, lo, hi), flush=True)
                    if served < 2 * r_ms / 1000:
                        verdict, why = fail("served only %.1f s: does not prove the reloads" % served)
                    elif not lo <= dt <= hi:
                        verdict, why = fail("reset %.1f s after the stop, outside %.1f..%.1f s" % (dt, lo, hi))
                    else:
                        verdict, why = "PASS", "reloads held the machine %.1f s; reset %.1f s after they stopped" % (served, dt)
            if verdict is None and a.control and "stopped" in ev and now - ev["stopped"][0] > ev["stopped"][1] / 1000 + 10:
                verdict, why = "PASS", "control: NO_REBOOT strapped, no reset %.0f s after the reloads stopped" % (
                    now - ev["stopped"][0])
            if verdict is None and now - t0 > a.timeout:
                verdict, why = fail("no result in %d s (seen: %s)" % (a.timeout, ", ".join(sorted(ev)) or "nothing"))
            if verdict is None:
                time.sleep(0.2)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
    print("[tco] %s%s: %s" % (verdict, " (control)" if a.control else "", why), flush=True)
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
