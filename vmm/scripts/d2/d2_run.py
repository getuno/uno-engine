#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm D2: the VM generation ID (vmgenid) of guests woken from snapshots (docs/D2_REPORT.md).

The S2 (VT-x, QEMU + KVM nested), S1 (SVM, QEMU TCG, --accel tcg) or S3 (VT-x, --vcpus 2) stand built
with the vmgenid device (make d2 / d2-s1 / d2-s3): the D1 guest kernel (CONFIG_VMGENID), d2/dsdt.dsl,
d2/vmgenid.c in the VMM and d2probe in the guest's /root. QEMU, consoles and the snapshot store are
scripts/s1/s1_run.py's. Emulator, NOT hardware.

Modes:
  scenario  boot A: the guest's vmgenid and GED drivers are bound, the ID page is reserved in the E820
            map, the guest reads the same ID at the same address as the VMM wrote (ACPI ADDR -> /dev/mem),
            writes to the ADDR ports change nothing. A snapshot while A runs (Ctrl-] s) keeps A's ID; A
            then reads 32 bytes of /dev/urandom (R_A). A hibernates and wakes in place eagerly and lazily:
            a new ID each time and the guest reseeds. Clones B (eager) and C (lazy) from the snapshot
            taken while A ran: each gets a new ID (prev = A's), the guest reseeds ("crng reseeded due to
            virtual machine fork", already before the first read) and its first /dev/urandom read differs from R_A and from the other
            clone's; B hibernates and wakes again: another new ID (prev = B's). Negative: a damaged
            snapshot is refused without a new ID or a notification.
  clones    boot, snapshot while running, R_A, then --clones N clones of that one snapshot (eager/lazy
            alternating): N + 1 IDs and N + 1 first /dev/urandom reads all different, every clone reseeded.
  refuse    (image built with -DD2_TEST_NO_ENTROPY; --snapshot of a normal image) a wake in a new
            instance must be refused ("no new VM generation ID"), the guest must not run or answer; a
            boot must not start the guest without a first ID.
  foreign   (--foreign-img: the plain image of the stand, without D2) a snapshot of a guest booted
            without the device must not be woken (eager, lazy): its page there is the guest's own RAM.

Every ID and every first random read go into result.json, also when the run fails (mutants: the same
bytes in two guests is the defect the device exists to prevent).
"""
import argparse
import copy
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "s1"))
import s1_run  # noqa: E402
from s1_run import Fail, Machine, copy_file, new_store  # noqa: E402

SLOW = 1  # slow_down()
RESEED = "crng reseeded due to virtual machine fork"
GEN = re.compile(rb"UNO_D2 VMGENID gen=(\d+) guid=([0-9a-f]{32}) prev=([0-9a-f]{32}) gpa=(0x[0-9a-f]+) "
                 rb"notify=([\w-]+) src=(\w+)")
BOOT = re.compile(rb"UNO_D2 VMGENID boot guid=([0-9a-f]{32}) gpa=(0x[0-9a-f]+) src=(\w+)")


def log(msg):
    print("[d2] %s" % msg, file=sys.stderr, flush=True)


class Run:
    def __init__(self):
        self.problems = []
        self.guids = {}     # label -> ID
        self.rands = {}     # label -> first 32 random bytes (hex)
        self.steps = []

    def problem(self, msg):
        log("PROBLEM: " + msg)
        self.problems.append(msg)


def login(m):
    m.expect(r"login: ", 600, "login prompt")
    m.send("root\n")
    m.expect(r"# ", 60)
    m.sh("dmesg -n 1")  # nothing of the kernel on the console between commands


def kv(out, key):
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == key:
            return p[1:]
    return None


def reseeds(m):
    out, _ = m.sh("dmesg | grep -c '%s'" % RESEED)
    return int(out.split()[-1])


def first_random(m, with_before=False):
    """The first thing a woken guest does (and A right after its running snapshot): 32 random bytes; and
    the VM-fork reseeds the kernel had logged just before (d2probe reads /dev/kmsg itself: no fork)."""
    out, rc = m.sh("/root/d2probe rand 32")
    r, b = kv(out, "D2RAND"), kv(out, "D2RESEEDS_BEFORE")
    if rc != 0 or not r or not b or int(b[0]) < 0:
        raise Fail("%s: d2probe rand: %r" % (m.name, out))
    return (r[0], int(b[0])) if with_before else r[0]


def guest_id(m):
    out, rc = m.sh("/root/d2probe addr; /root/d2probe guid")
    a, g = kv(out, "D2ADDR"), kv(out, "D2GUID")
    if rc != 0 or not a or not g:
        raise Fail("%s: d2probe addr/guid: %r" % (m.name, out))
    return int(a[0], 16), g[0]


def boot_checks(m, run):
    """After the boot: what the guest sees of the device."""
    b = BOOT.search(bytes(m.out))
    if not b:
        raise Fail("%s: no 'UNO_D2 VMGENID boot' line from the VMM" % m.name)
    vmm_guid, gpa = b.group(1).decode(), int(b.group(2), 16)
    out, _ = m.sh("ls /sys/bus/platform/drivers/vmgenid/ /sys/bus/platform/drivers/acpi-ged/; "
                  "grep -c 'ACPI:Ged' /proc/interrupts; "
                  "for d in /sys/firmware/memmap/*; do echo MEMMAP $(cat $d/start) $(cat $d/end) $(cat $d/type | tr ' ' _); done")
    if "UNOV0001:00" not in out:
        run.problem("%s: the vmgenid driver is not bound to UNOV0001:00: %r" % (m.name, out[:300]))
    if "ACPI0013:00" not in out:
        run.problem("%s: the GED driver is not bound to ACPI0013:00: %r" % (m.name, out[:300]))
    if not re.search(r"^[1-9]\d*$", out, re.M):
        run.problem("%s: no 'ACPI:Ged' interrupt in /proc/interrupts" % m.name)
    mm = [l.split()[1:] for l in out.splitlines() if l.startswith("MEMMAP ")]
    page = [x for x in mm if int(x[0], 16) <= gpa and int(x[1], 16) >= gpa + 0xfff]
    if len(page) != 1 or page[0][2] != "Reserved":
        run.problem("%s: the ID page 0x%x in the guest's E820 map: %s" % (m.name, gpa, page))
    g_addr, g_guid = guest_id(m)
    if g_addr != gpa or g_guid != vmm_guid:
        run.problem("%s: the guest reads ID %s at 0x%x, the VMM wrote %s at 0x%x" % (m.name, g_guid, g_addr, vmm_guid, gpa))
    out, rc = m.sh("/root/d2probe poke")
    if "D2POKE" not in out or " OK" not in out:
        run.problem("%s: guest writes to the ADDR ports moved the ID: %r" % (m.name, out))
    n = reseeds(m)
    if n != 0:
        run.problem("%s: %d VM-fork reseeds right after boot" % (m.name, n))
    log("%s: vmgenid + GED drivers bound, ID page 0x%x reserved in E820, guest reads the VMM's ID %s; port "
        "writes ignored" % (m.name, gpa, vmm_guid))
    return vmm_guid, gpa


def snapshot_running(m, run, label):
    """Ctrl-] s: a snapshot, the guest continues; its ID does not change (it is not a restore)."""
    since = len(m.out)
    m.esc("s")
    m.expect(r"UNO_S1 SNAPSHOT seq=(\d+) ", 120, "snapshot")
    if m.find_after(since, GEN, 1):
        run.problem("%s: a snapshot of the running guest made a new ID" % label)


def hibernate(m):
    m.esc("h")
    mm = m.expect(r"UNO_S1 HIBERNATED seq=(\d+) ", 120, "hibernate")
    return int(mm.group(1))


def destroy(m):
    """Ctrl-] x after a hibernate. No 'DESTROYED' in time: still a failure, but say whether it came after
    one more console command (Ctrl-] p) - the VMM had not seen the input - or not at all."""
    since = len(m.out)
    m.esc("x")
    if m.find_after(since, rb"UNO_S1 DESTROYED", 30):
        return
    m.esc("p")
    late = m.find_after(since, rb"UNO_S1 DESTROYED", 15)
    raise Fail("%s: no 'UNO_S1 DESTROYED' 30 s after Ctrl-] x (%s)" % (
        m.name, "it came after one more console command: the VMM had not taken the input" if late else
        "not even after one more console command"))


def after_wake(m, run, label, prev_expected, since):
    """A restore just happened (in place or in a new instance): the VMM's new ID, notification, the
    guest's first random bytes, its reseed, the ID it reads."""
    g = m.expect(GEN, 60, "new VM generation ID (%s)" % label)
    m.expect(r"UNO_S1 RESUMED (\w+) ([\w-]+) seq=(\d+)", 30, "resumed")
    guid, prev, notify = g.group(2).decode(), g.group(3).decode(), g.group(5).decode()
    t0 = time.monotonic()
    r, n_before = first_random(m, with_before=True)  # the reseed must be done before this first read
    t_rand = time.monotonic() - t0
    out, _ = m.sh("dmesg | grep '%s' | tail -n 1; dmesg | grep -c '%s'" % (RESEED, RESEED))
    n_reseed = int(out.split()[-1])
    g_addr, g_guid = guest_id(m)
    step = dict(label=label, guid=guid, prev=prev, notify=notify, src=g.group(6).decode(), first_random=r,
                reseeds_in_guest=n_reseed, reseeds_before_first_read=n_before, guest_reads_guid=g_guid, first_random_s=round(t_rand, 3))
    run.steps.append(step)
    run.guids[label] = guid
    run.rands[label] = r
    if guid == prev:
        run.problem("%s: the restore kept the ID %s" % (label, guid))
    if prev_expected is not None and prev != prev_expected:
        run.problem("%s: ID before the restore %s, expected %s (the snapshot's)" % (label, prev, prev_expected))
    if notify != "delivered":
        run.problem("%s: notification %s" % (label, notify))
    if n_before != n_reseed:
        run.problem("%s: the guest reseeded only after its first random read (%d before, %d after)" % (
            label, n_before, n_reseed))
    if g_guid != guid:
        run.problem("%s: the guest reads ID %s, the VMM wrote %s" % (label, g_guid, guid))
    log("%s: new ID %s (was %s), notify %s, guest reseeds %d, first random %s..." % (
        label, guid, prev, notify, n_reseed, r[:16]))
    return step, n_reseed


def http_ok(m, timeout=60):
    """The woken guest is alive on the network too (inetd from the boot setup)."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout * SLOW:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/" % m.fwd_port, timeout=10) as r:
                if b"D2_GUEST" in r.read():
                    return True
        except Exception:
            pass
        m.pump(time.monotonic() + 0.1)
    return False


SETUP = ("echo '#!/bin/sh' > /tmp/resp.sh; echo 'read l' >> /tmp/resp.sh; "
         "echo 'printf \"HTTP/1.0 200 OK\\r\\n\\r\\nD2_GUEST\\n\"' >> /tmp/resp.sh; chmod +x /tmp/resp.sh && "
         "echo '8080 stream tcp nowait root /tmp/resp.sh resp.sh' > /tmp/inetd.conf && inetd /tmp/inetd.conf")


def boot_a(a, run, store, disk):
    new_store(store)
    a.mkdisk_fn(disk)
    m = Machine(a, "A", store, disk, "boot")
    m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
    login(m)
    m.sh(SETUP)
    boot_guid, gpa = boot_checks(m, run)
    run.guids["A boot"] = boot_guid
    return m, boot_guid, gpa


def settle(a, m):
    """--settle S: let A run until S s of uptime before its snapshot. Linux reseeds its CRNG by itself
    every uptime/2 s while uptime < 120 s (every 60 s after), mixing in interrupt timing; a snapshot taken
    close to such a reseed makes copies diverge by chance - no protection, and it hides the defect of
    the mutants. After 120 s the chance of that within the ~0.2 s from a wake to the first read is small."""
    if not a.settle:
        return
    while True:
        out, _ = m.sh("cut -d. -f1 /proc/uptime")
        up = int(out.split()[-1])
        if up >= a.settle:
            log("A: uptime %d s before the snapshot (--settle %d)" % (up, a.settle))
            return
        deadline = time.monotonic() + min(20, a.settle - up)
        while time.monotonic() < deadline:
            m.pump(deadline)


def running_snapshot(a, m, run, store, snap):
    """Snapshot while A runs, then A's own first random read after it (what a clone must not repeat)."""
    settle(a, m)
    snapshot_running(m, run, "A")
    r = first_random(m)
    run.rands["A after its running snapshot"] = r
    _, g = guest_id(m)
    if g != run.guids["A boot"]:
        run.problem("A: ID changed by a snapshot without a restore: %s" % g)
    copy_file(store, snap)
    log("A: snapshot while running; A's next random %s..." % r[:16])


def wake_clone(a, run, name, store_src, disk_src, mode, prev):
    st, dk = os.path.join(a.out, "store-%s.bin" % name), os.path.join(a.out, "disk-%s.img" % name)
    copy_file(store_src, st)
    copy_file(disk_src, dk)
    m = Machine(a, name, st, dk, mode)
    m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
    since = m.pos
    step, n = after_wake(m, run, name, prev, since)
    if n != 1:
        run.problem("%s: %d VM-fork reseeds in the guest after its wake, expected 1" % (name, n))
    if not http_ok(m):
        run.problem("%s: the woken guest does not answer HTTP" % name)
    return m, st, dk, step


def distinct(run, what, d):
    vals = list(d.items())
    for i in range(len(vals)):
        for j in range(i + 1, len(vals)):
            if vals[i][1] == vals[j][1]:
                run.problem("same %s in '%s' and '%s': %s" % (what, vals[i][0], vals[j][0], vals[i][1]))


def scenario(a, run):
    store, disk = os.path.join(a.out, "store-A.bin"), os.path.join(a.out, "disk-A.img")
    snap0 = os.path.join(a.out, "snap-running.bin")
    m, boot_guid, gpa = boot_a(a, run, store, disk)
    running_snapshot(a, m, run, store, snap0)
    disk0 = os.path.join(a.out, "disk-running.img")
    # (the disk of a running guest: the clones only read the root fs from the initrd; the copy is for
    # them to have a disk at all)
    copy_file(disk, disk0)

    # in place: hibernate, destroy, wake eagerly then lazily; each a new ID, each a reseed
    prev = boot_guid
    for i, mode in enumerate(("e", "l")):
        hibernate(m)
        destroy(m)
        since = m.pos
        m.esc(mode)
        label = "A in-place %s" % ("eager" if mode == "e" else "lazy")
        step, n = after_wake(m, run, label, prev, since)
        if n != i + 1:
            run.problem("%s: %d VM-fork reseeds in the guest, expected %d" % (label, n, i + 1))
        prev = step["guid"]
    if not http_ok(m):
        run.problem("A: no HTTP answer after the in-place wakes")
    m.stop()

    # clones of the snapshot taken while A ran
    for name, mode in (("clone-B", "eager"), ("clone-C", "lazy")):
        m, st, dk, step = wake_clone(a, run, name, snap0, disk0, mode, boot_guid)
        if name == "clone-B":
            # B's own hibernate -> wake in a new instance: again a new ID, the snapshot's being B's
            hibernate(m)
            m.stop()
            m2 = Machine(a, "clone-B-again", st, dk, "lazy")
            m2.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
            step2, n = after_wake(m2, run, "clone-B-again", step["guid"], m2.pos)
            if n != 2:
                run.problem("clone-B-again: %d VM-fork reseeds in the guest, expected 2" % n)
            m2.stop()
        else:
            m.stop()
    distinct(run, "VM generation ID", run.guids)
    distinct(run, "first /dev/urandom bytes", run.rands)

    # negative: a damaged snapshot is refused before any new ID or notification
    neg = os.path.join(a.out, "neg.bin")
    copy_file(snap0, neg)
    with open(neg, "r+b") as f:
        f.seek(s1_run.SNAP_OFF + 200)
        b = f.read(1)
        f.seek(s1_run.SNAP_OFF + 200)
        f.write(bytes([b[0] ^ 1]))
    m = Machine(a, "negative-damaged", neg, disk0, "eager", fatal=False)
    m.expect(r"UNO_S1 VMM ready", 120)
    start = m.pos
    m.expect(r"header hash mismatch", 60)
    if not m.find_after(start, rb"UNO_S1 RESTORE FAILED", 30):
        run.problem("negative: no 'UNO_S1 RESTORE FAILED' for a damaged snapshot")
    if m.find_after(start, GEN, 3):
        run.problem("negative: a refused snapshot still got a new ID / notification")
    m.stop()
    os.remove(neg)
    log("negative: damaged snapshot refused, no new ID, no notification")


def clones(a, run):
    store, disk = os.path.join(a.out, "store-A.bin"), os.path.join(a.out, "disk-A.img")
    snap0, disk0 = os.path.join(a.out, "snap-running.bin"), os.path.join(a.out, "disk-running.img")
    m, boot_guid, gpa = boot_a(a, run, store, disk)
    running_snapshot(a, m, run, store, snap0)
    copy_file(disk, disk0)
    m.stop()
    for i in range(1, a.clones + 1):
        mode = "lazy" if i % 2 == 0 else "eager"
        m, st, dk, step = wake_clone(a, run, "clone-%02d-%s" % (i, mode), snap0, disk0, mode, boot_guid)
        m.stop()
        os.remove(st)
        os.remove(dk)
    distinct(run, "VM generation ID", run.guids)
    distinct(run, "first /dev/urandom bytes", run.rands)


def refuse(a, run):
    """Image built with -DD2_TEST_NO_ENTROPY (every draw of an ID fails): a snapshot of a normal d2 image
    must not wake (the restore is refused before it touches anything), and a fresh boot must not start
    the guest without a first ID."""
    store, disk = os.path.join(a.out, "store.bin"), os.path.join(a.out, "disk.img")
    if not a.snapshot:
        raise Fail("refuse: --snapshot of a normal d2 image is needed")
    copy_file(a.snapshot, store)
    a.mkdisk_fn(disk)
    m = Machine(a, "refuse-wake", store, disk, "eager", fatal=False)
    m.expect(r"UNO_S1 VMM ready", 120)
    start = m.pos
    m.expect(r"no entropy for a new VM generation ID", 60)
    if not m.find_after(start, rb"UNO_S1 RESTORE FAILED", 30):
        run.problem("refuse: no 'UNO_S1 RESTORE FAILED'")
    if m.find_after(start, rb"UNO_S1 RESUMED", 5) or m.find_after(start, GEN, 1):
        run.problem("refuse: the guest was resumed / got an ID without entropy")
    try:
        urllib.request.urlopen("http://127.0.0.1:%d/" % m.fwd_port, timeout=10).read()
        run.problem("refuse: the guest answered on the network")
    except Exception:
        pass
    m.stop()
    m = Machine(a, "refuse-boot", store, disk, "boot", fatal=False)
    if not m.find_after(0, rb"UNO_D2 VMGENID: no entropy for the first ID", 120):
        run.problem("refuse: a boot without entropy did not refuse the device")
    if m.find_after(0, rb"login: ", 20):
        run.problem("refuse: the guest booted without a VM generation ID")
    m.stop()
    log("refuse: without entropy a wake is refused and a boot does not start the guest")


def foreign(a, run):
    """A snapshot of a guest booted WITHOUT the device (--foreign-img: the plain S1/S2/S3 image) must not
    be woken by a VMM with it: the page where the ID would be is that guest's own RAM (no mark there),
    nothing may be written into it. Eager and lazy."""
    if not a.foreign_img:
        raise Fail("foreign: --foreign-img (an image without D2) is needed")
    b = copy.copy(a)
    b.img = a.foreign_img
    store, disk = os.path.join(a.out, "store-plain.bin"), os.path.join(a.out, "disk-plain.img")
    new_store(store)
    a.mkdisk_fn(disk)
    m = Machine(b, "plain", store, disk, "boot")
    m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
    if m.find_after(0, rb"UNO_D2 VMGENID", 1):
        raise Fail("foreign: the image %s has the D2 device" % a.foreign_img)
    login(m)
    hibernate(m)
    m.stop()
    for mode in ("eager", "lazy"):
        st, dk = os.path.join(a.out, "store-%s.bin" % mode), os.path.join(a.out, "disk-%s.img" % mode)
        copy_file(store, st)
        copy_file(disk, dk)
        m = Machine(a, "foreign-" + mode, st, dk, mode, fatal=False)
        m.expect(r"UNO_S1 VMM ready", 120)
        start = m.pos
        m.expect(r"the snapshot has no VM generation ID", 120, "refusal (%s)" % mode)
        if not m.find_after(start, rb"UNO_S1 RESTORE FAILED", 30):
            run.problem("foreign %s: no 'UNO_S1 RESTORE FAILED'" % mode)
        if m.find_after(start, rb"UNO_S1 RESUMED", 5) or m.find_after(start, GEN, 1):
            run.problem("foreign %s: the guest was resumed / got an ID" % mode)
        m.stop()
    log("foreign: a snapshot of a guest without the device is not woken (eager, lazy)")


def slow_down(k):
    """S1 (SVM) runs under QEMU TCG, several times slower than S2 under KVM: every wait k times longer."""
    global SLOW
    SLOW = k
    if k == 1:
        return
    ex, sh, fa = Machine.expect, Machine.sh, Machine.find_after
    Machine.expect = lambda self, rx, timeout, what=None: ex(self, rx, timeout * k, what)
    Machine.sh = lambda self, cmd, timeout=120: sh(self, cmd, timeout * k)
    Machine.find_after = lambda self, since, rx, timeout: fa(self, since, rx, timeout * k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--mkdisk", required=True)
    ap.add_argument("--cpu", default="host,+vmx")
    ap.add_argument("--accel", default="kvm")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--clones", type=int, default=10)
    ap.add_argument("--snapshot", help="refuse: a snapshot (store file) of a normal d2 image")
    ap.add_argument("--foreign-img", help="foreign: the plain image (no D2) of the same stand")
    ap.add_argument("mode", choices=["scenario", "clones", "refuse", "foreign"])
    ap.add_argument("--smp", type=int, default=1, help="S3: host cores of the machine (QEMU -smp)")
    ap.add_argument("--vcpus", type=int, default=1, help="S3: VCPUs of the guest (as the image was built)")
    ap.add_argument("--settle", type=int, default=125,
                    help="A's uptime (s) before its running snapshot (settle(); 0: at once)")
    ap.add_argument("--slow", type=float, default=0,
                    help="timeouts x this (default: 5 with --accel tcg, the S1 image under QEMU TCG; else 1)")
    a = ap.parse_args()
    a.smp_args, a.vmx_deadline = (["-smp", str(a.smp)] if a.smp > 1 else []), False
    slow_down(a.slow or (5 if a.accel == "tcg" else 1))
    os.makedirs(a.out, exist_ok=True)
    a.mkdisk_fn = lambda path: subprocess.run([a.mkdisk, path, "1", "512", "16777216", "GPT"], check=True,
                                              stdout=subprocess.DEVNULL)
    run = Run()
    t0 = time.monotonic()
    ok, reason = True, ""
    signal.signal(signal.SIGALRM, lambda *x: (_ for _ in ()).throw(Fail("global timeout %d s" % a.timeout)))
    signal.alarm(int(a.timeout))
    try:
        {"scenario": scenario, "clones": clones, "refuse": refuse, "foreign": foreign}[a.mode](a, run)
    except Fail as e:
        ok, reason = False, str(e)
    finally:
        signal.alarm(0)
        for m in list(s1_run.LIVE):
            m.stop(linger=1)
    if run.problems:
        ok = False
        reason = (reason + "; " if reason else "") + "; ".join(run.problems)
    # same first random bytes in two guests: the defect itself, named in the result
    same = [(x, y) for i, (x, rx) in enumerate(run.rands.items()) for (y, ry) in list(run.rands.items())[i + 1:] if rx == ry]
    res = dict(ok=ok, reason=reason, mode=a.mode, wall_s=round(time.monotonic() - t0), guids=run.guids,
               first_random=run.rands, identical_random_pairs=same, steps=run.steps,
               note=("QEMU TCG, nested SVM (-cpu %s, S1 VMM): emulator, NOT hardware" % a.cpu if a.accel == "tcg" else
                     "QEMU + %s, nested VT-x (-cpu %s, %s VMM, %d VCPU(s)): emulator, NOT hardware" % (
                         a.accel.upper(), a.cpu, "S3" if a.vcpus > 1 else "S2", a.vcpus)))
    with open(os.path.join(a.out, "result.json"), "w") as f:
        json.dump(res, f, indent=1)
    log("identical first random reads: %d pair(s)%s" % (len(same), (" " + str(same[:4])) if same else ""))
    log("%s %s" % ("PASS" if ok else "FAIL", reason))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
