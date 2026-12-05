#!/usr/bin/env python3
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Does the watchdog inside Spark's demo-node image reset the machine? (docs/DEMO_NODE_WATCHDOG.md §2) The image's own
# QEMU machine (q35 + intel-iommu + igb behind the second root port, as Spark's netlog/check.py), KVM, and
# -global ICH9-LPC.noreboot=false so that the TCO's second expiry resets. Its manager (cellmgr) is the wdog's client:
# alive = the edge's status lines it copies to the console. The console goes into a FIFO this script reads; when it
# stops reading, the 4 KiB pipe fills, the manager spins on the UART's THRE and alive stops - a hung manager.
#
#   spark_img_reset.py --img <image dir> --work DIR --feed-s 200 --limit 500   alive, then a hung manager
#   spark_img_reset.py --img <image dir> --work DIR --no-nic --feed-s 400 --limit 400   no alive at all
# Expected: 90 s after the last alive; 300 s after the start without one. The edge's uptime in its status lines gives
# the wall time of the last alive (a fit over the lines read). QMP WATCHDOG + SHUTDOWN(guest-reset) = the TCO reset
# the machine. Nothing is written outside --work. Results 4.12: docs/DEMO_NODE_WATCHDOG.md §3.
import argparse
import fcntl
import json
import os
import re
import socket
import subprocess
import threading
import time

F_SETPIPE_SZ = 1031


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--feed-s", type=float, required=True, help="read the console this long, then stop reading")
    ap.add_argument("--limit", type=float, default=700)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--cpus", default="0-3")
    ap.add_argument("--no-nic", action="store_true", help="no igb: the edge never talks, no alive at all (boot timeout)")
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    pin, pout, qmp = (os.path.join(a.work, n) for n in ("con.in", "con.out", "qmp.sock"))
    for p in (pin, pout, qmp):
        if os.path.exists(p):
            os.remove(p)
    os.mkfifo(pin)
    os.mkfifo(pout)
    fin = os.open(pin, os.O_RDWR)                       # QEMU's input: held open, never written
    fout = os.open(pout, os.O_RDONLY | os.O_NONBLOCK)   # QEMU's output
    fcntl.fcntl(fout, F_SETPIPE_SZ, 4096)
    q = ["nice", "-n", "10", "taskset", "-c", a.cpus, a.qemu,
         "-machine", "q35", "-accel", "kvm", "-cpu", "host,host-phys-bits-limit=35", "-m", "4G", "-smp", "1",
         "-global", "q35-pcihost.pci-hole64-size=%d" % (1 << 30), "-global", "ICH9-LPC.noreboot=false",
         "-display", "none", "-no-reboot", "-device", "intel-iommu", "-monitor", "none",
         "-chardev", "pipe,id=con,path=" + os.path.join(a.work, "con"), "-serial", "chardev:con",
         "-qmp", "unix:%s,server=on,wait=off" % qmp,
         "-device", "pcie-root-port,id=rp1,bus=pcie.0,chassis=1,addr=0x1c.0,multifunction=on",
         "-device", "pcie-root-port,id=rp2,bus=pcie.0,chassis=2,addr=0x1c.1",
         ] + ([] if a.no_nic else ["-netdev", "user,id=n0", "-device", "igb,netdev=n0,bus=rp2,mac=52:54:00:12:34:56"]) + [
         "-kernel", os.path.join(a.img, "sel4_32.elf"), "-initrd", os.path.join(a.img, "loader.img")]
    qlog = open(os.path.join(a.work, "qemu.log"), "w")
    t0 = time.monotonic()
    proc = subprocess.Popen(q, stdout=qlog, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    ev = []
    lines = []          # (t, line) read while feeding

    def qmp_events():
        s = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                s.connect(qmp)
                break
            except OSError:
                time.sleep(0.1)
        f = s.makefile("rw")
        f.readline()
        f.write('{"execute":"qmp_capabilities"}\n')
        f.flush()
        for l in f:
            m = json.loads(l)
            if "event" in m:
                ev.append((time.monotonic() - t0, m["event"], m.get("data", {})))

    threading.Thread(target=qmp_events, daemon=True).start()
    buf = b""
    stopped = None
    with open(os.path.join(a.work, "serial.log"), "wb") as slog:
        while proc.poll() is None and time.monotonic() - t0 < a.limit:
            t = time.monotonic() - t0
            if t < a.feed_s:
                try:
                    d = os.read(fout, 65536)
                except BlockingIOError:
                    d = b""
                if d:
                    slog.write(d)
                    slog.flush()
                    buf += d
                    while b"\n" in buf:
                        l, buf = buf.split(b"\n", 1)
                        lines.append((t, l.decode("utf-8", "replace").rstrip("\r")))
            elif stopped is None:
                stopped = t
            time.sleep(0.05)
        end = time.monotonic() - t0
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        tail = b""
        while True:
            try:
                d = os.read(fout, 65536)
            except BlockingIOError:
                break
            if not d:
                break
            tail += d
        slog.write(tail)
    os.close(fin)
    os.close(fout)
    time.sleep(0.3)
    first = next((t for t, l in lines if "watchdog: first alive" in l), None)
    healthy = next((t for t, l in lines if "watchdog: healthy" in l), None)
    wd = [l for t, l in lines if re.search(r"\bwdog\b|watchdog", l)]
    edge_t = [t for t, l in lines if "edge" in l.lower()]
    # the edge's status lines carry its uptime ("EDGE: 415 s"): fit wall = k * uptime + b on the lines read, then
    # the last line the manager finished copying (in the buffer after the stop) gives the wall time of its last alive
    pts = [(int(m.group(1)), t) for t, l in lines for m in [re.match(r"EDGE: (\d+) s:", l)] if m]
    with open(os.path.join(a.work, "lines.txt"), "w") as f:
        f.writelines("%.2f %s\n" % (t, l[:80]) for t, l in lines)
    last_alive = None
    tl = tail.decode("utf-8", "replace").replace("\r", "").split("\n")
    done = [int(m.group(1)) for l in tl[:-1] for m in [re.match(r"EDGE: (\d+) s:", l)] if m]
    if len(pts) >= 2 and (done or pts):
        n = len(pts)
        mx = sum(x for x, _ in pts) / n
        my = sum(y for _, y in pts) / n
        k = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
        b = my - k * mx
        err = max(abs(k * x + b - y) for x, y in pts)
        u = (done or [pts[-1][0]])[-1]
        last_alive = k * u + b
        print("fit: wall = %.4f * edge_uptime %+.1f (max error %.1f s); last complete edge line %d s -> wall %.1f s"
              % (k, b, err, u, last_alive))
    wev = next((e for e in ev if e[1] == "WATCHDOG"), None)
    sev = next((e for e in ev if e[1] == "SHUTDOWN"), None)
    print("run: %.1f s, qemu exit %s; console read %d lines until %s" % (end, proc.returncode, len(lines),
          "%.1f s" % stopped if stopped is not None else "the end"))
    for l in wd[:12]:
        print("  console: " + l)
    print("first alive at %s, healthy at %s; last console line read at %s" % (
        "%.1f s" % first if first is not None else "-", "%.1f s" % healthy if healthy is not None else "-",
        "%.1f s" % lines[-1][0] if lines else "-"))
    if edge_t:
        print("edge lines: %d, last at %.1f s" % (len(edge_t), edge_t[-1]))
    for e in ev:
        print("  QMP %.1f s %s %s" % e)
    print("buffered after the stop (%d bytes), its last lines:" % len(tail))
    for l in tail.decode("utf-8", "replace").replace("\r", "").splitlines()[-6:]:
        print("  | " + l)
    if wev and sev:
        print("VERDICT: TCO reset at %.1f s (%.1f s after reading stopped%s)" % (wev[0], wev[0] - (stopped or 0),
              ", %.1f s after the last alive" % (wev[0] - last_alive) if last_alive is not None else ""))
    elif sev:
        print("VERDICT: a reset WITHOUT the watchdog at %.1f s: %s" % (sev[0], sev[2]))
    else:
        print("VERDICT: no reset within %.0f s" % end)


if __name__ == "__main__":
    main()
