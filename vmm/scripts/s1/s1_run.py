#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm S1/S2/S3: drive the snapshot stand (s1/, docs/S1_X86_SNAPSHOT_DESIGN.md) in QEMU: TCG for S1
(SVM), --accel kvm for S2 (s2/, VT-x nested under KVM; docs/S2_REPORT.md) and S3 (s3/, a guest with
--vcpus N VCPUs on --smp M host cores; docs/S3_REPORT.md).

Every QEMU instance gets: the S1 image (seL4 with SVM + the S1 VMM), a disk (raw, virtio-blk), a
network with a host->guest port forward (guest port 8080) and the snapshot store: a 512 MiB host
file mapped into the machine with ivshmem-plain (BAR2 at 0xC000_0000). The first page of the store
is the control page: the script writes there what the VMM does at start (boot Linux, or wake the
snapshot in the store eagerly or lazily). On the console the VMM takes Ctrl-] + letter as commands
(h hibernate, x destroy, e/l wake in place eagerly/lazily).

Modes (stdlib only; run with python3 -I):
  scenario   boot, workload, in-place sleep/wake (eager, lazy), hibernate -> new instance eager ->
             new instance lazy -> clones B and C from one snapshot, each wakes again from its own
  cycles     --cycles N hibernate -> wake in a new instance (eager/lazy alternating), checks each
  shell      interactive QEMU with the store and disk of --out (Ctrl-A x quits)
  negative   only the negative tests, on snap-A.bin / disk-A-snap.img a scenario left in --out
             (--neg-profile-only: only the CPU profile ones, scripts/s4/mutants.sh)
  cpuid      S4 test (a): boot the guest once per --cpuid-cpus QEMU -cpu model, dump the CPUID the guest
             sees (/root/cpuiddump) and the identity lines of /proc/cpuinfo; all dumps must be equal
  tsc        S5 (guest TSC scaling): the guest boots on a "host" whose TSC runs at --tsc-base Hz and wakes
             in turn on hosts at --tsc-factors times that rate (QEMU -cpu ...,tsc-frequency=; TCG needs the
             test QEMU of scripts/s5/build-qemu.sh, with +tsc-scale = AMD TscRateMsr); after every wake the
             usual checks and the guest clock's rate against the host's over --tsc-rate-s s (+-2 %%); the
             VMM's ratio must be guest rate / host rate. Then refusals: a host without TscRateMsr, a ratio
             out of the hardware's range (--tsc-no-neg: none)

CPU profile (S4, docs/SNAPSHOT_CPU_PROFILE.md): --profile NAME starts every VM with that profile (control
page at +0x100, magic UNOS4PRF); default: the VMM build's (make S2_CPU_PROFILE=...).

After every wake the guest is checked: the counter process (same PID) continues without a gap,
4 MiB of random data in RAM and 1 MiB on the disk keep their sha256 (the disk one re-read after
drop_caches), a log file the guest keeps open on the disk is contiguous, an awk float loop keeps
giving the right number, the guest's uptime did not jump over the sleep, a 2 s sleep takes ~2 s,
a host HTTP request to the guest gets the guest's answer, the guest can fetch from the host, and
no kernel warning appears. With --vcpus N > 1 (S3) also: the guest has as many CPUs online as before
the sleep, a pinned load with a checksum runs on every one of them and each takes timer interrupts,
and the TSCs of all CPUs agree (x2load tsc); a CPU is switched off before some snapshots and on again
after the wake (it sleeps waiting for a SIPI), and a snapshot of another VCPU count is refused.
Everything here is QEMU emulation (TCG, or KVM with nested VT-x), NOT hardware.
"""
import argparse
import base64
import copy
import http.server
import json
import os
import random
import re
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "cpuprof"))
import s1fmt  # noqa: E402
import gen as cpuprof  # noqa: E402  (cpuprof/gen.py: the profiles the VMM is built with)

STORE_SIZE = 512 << 20
SNAP_OFF = 0x200000
ACTION = {"boot": 0, "eager": 1, "lazy": 2}
ESC = b"\x1d"
# a guest kernel console message inside a command's output: at the start of a line, or in the middle
# of one (between the command's text and its newline: "DISKSUM_OK[   35.46] sha256sum (508) used
# greatest stack depth: 13016 bytes left"); not the dmesg lines the check prints itself ("WARNL [...")
KMSG = re.compile(r"(?<!WARNL )\[ *\d+\.\d+\] [^\n]*(\n|$)")
FATAL = re.compile(rb"(Kernel panic|KERNEL PANIC|MON\|ERROR|seL4 root server abort|Unhandled fault|"
                   rb"VCPU will not be resumed|LDR\|ERROR|BUG: |Oops|general protection fault|Call Trace|"
                   rb"CLIENT_VMM\|ERROR(?! \(lapic_write_icr_low)|UNO_S1 [A-Z ]*FAILED|rcu: INFO|soft lockup|hung_task)[^\n]*\n")
# (the guest's INIT IPI at boot is a known, harmless VMM complaint: libvmm has no INIT for 1 VCPU)
GUEST_WARN = (r"clocksource.*unstable|TSC.*(unstable|skew|wrong)|rcu.*stall|hung_task|soft lockup|watchdog|Oops|BUG|"
              r"WARNING:|general protection")


def log(msg):
    print("[s1] %s" % msg, file=sys.stderr, flush=True)


class Fail(Exception):
    pass


def port_pick():
    rng = os.environ.get("UNO_VMM_PORT_RANGE", "42600-42899")
    lo, hi = (int(x) for x in rng.split("-"))
    ports = list(range(lo, hi + 1))
    random.shuffle(ports)
    for p in ports:
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p, s
        except OSError:
            s.close()
    raise SystemExit("no free port in " + rng)


class HostHttp:
    """127.0.0.1 server the guest fetches from (guest -> host direction)."""

    def __init__(self, token):
        body = ("S1_HOST_%s\n" % token).encode()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        port, s = port_pick()
        s.close()
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        self.port = port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


# struct cpu_profile_ctl (cpuprof/cpu_profile.h) at CPU_PROFILE_CTL_OFF of the control page
PROF_OFF = 0x100
PROF_CTL = struct.Struct("<8s32sIIII")
PROF_OVR = struct.Struct("<6I")
REGS = {"eax": 0, "ebx": 1, "ecx": 2, "edx": 3}


def write_ctl(store, action, prof=None):
    """prof: dict(name="" (the build's default), version=0 (any), flags, overrides=[(leaf, subleaf, reg,
    op, value)]): op 0 clears the bits of value in the host's CPUID register, op 1 makes it read value
    (test only: what the VMM's host coverage check sees)."""
    prof = prof or {}
    ovr = prof.get("overrides", [])
    with open(store, "r+b") as f:
        f.write(b"UNOS1CTL" + struct.pack("<II", 1, ACTION[action]) + bytes(48))
        f.seek(PROF_OFF)
        f.write(PROF_CTL.pack(b"UNOS4PRF", prof.get("name", "").encode(), prof.get("version", 0), len(ovr),
                              prof.get("flags", 0), 0)
                + b"".join(PROF_OVR.pack(*o, 0) for o in ovr) + bytes(PROF_OVR.size * (4 - len(ovr))))


def read_ctl(store):
    with open(store, "rb") as f:
        b = f.read(64)
    magic, ver, action, saves, restores, seq, size, pages, status = struct.unpack("<8sIIQQQQQQ", b)
    return dict(saves=saves, restores=restores, seq=seq, size=size, pages=pages, status=status)


def new_store(path):
    with open(path, "wb") as f:
        f.truncate(STORE_SIZE)


def copy_file(src, dst):
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", src, dst], check=True)


LIVE = []


class Machine:
    """One QEMU instance and its console."""

    def __init__(self, a, name, store, disk, action, fatal=True, prof=None, cpu=None):
        self.a, self.name, self.fatal = a, name, fatal
        self.fwd_port, s = port_pick()
        s.close()
        write_ctl(store, action, prof if prof is not None else getattr(a, "prof", None))  # (d2_run.py: no --profile)
        self.logf = open(os.path.join(a.out, name + ".log"), "wb")
        cmd = [a.qemu, "-machine", "pc", "-accel", a.accel, "-cpu", cpu or a.cpu] + a.smp_args + [
               "-m", "size=2G", "-nographic", "-serial", "mon:stdio", "-vga", "none", "-kernel", a.kernel, "-initrd", a.img,
               "-drive", "file=%s,format=raw,if=none,id=hd" % disk,
               "-device", "virtio-blk-pci,drive=hd,addr=0x3.0",
               "-device", "virtio-net-pci,netdev=netdev0,addr=0x2.0",
               "-netdev", "user,id=netdev0,hostfwd=tcp:127.0.0.1:%d-:8080" % self.fwd_port,
               "-object", "memory-backend-file,id=s1store,size=%d,mem-path=%s,share=on" % (STORE_SIZE, store),
               "-device", "ivshmem-plain,memdev=s1store,addr=0x5.0"]
        self.t0 = time.monotonic()
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  bufsize=0, start_new_session=True)
        self.out = bytearray()
        self.pos = 0
        self.fatal_checked = 0
        self.n = 0
        LIVE.append(self)
        log("%s: QEMU started (%s, port %d%s)" % (name, action, self.fwd_port, ", -cpu " + cpu if cpu else ""))

    def pump(self, deadline):
        rem = max(0.0, deadline - time.monotonic())
        r, _, _ = select.select([self.p.stdout], [], [], min(rem, 0.05))
        if r:
            chunk = os.read(self.p.stdout.fileno(), 65536)
            if not chunk:
                return False
            self.out.extend(chunk)
            self.logf.write(chunk)
            self.logf.flush()
        return self.p.poll() is None or bool(r)

    def check_fatal(self):
        if not self.fatal:
            return
        m = FATAL.search(bytes(self.out[max(0, self.fatal_checked - 200):]))
        self.fatal_checked = len(self.out)
        if m:
            raise Fail("%s: fatal marker %r" % (self.name, m.group(0).decode(errors="replace")))

    def expect(self, rx, timeout, what=None):
        rx = re.compile(rx.encode() if isinstance(rx, str) else rx)
        deadline = time.monotonic() + timeout
        while True:
            m = rx.search(bytes(self.out[self.pos:]))
            if m:
                self.pos += m.end()
                return m
            self.check_fatal()
            if time.monotonic() > deadline:
                raise Fail("%s: timeout waiting for %s" % (self.name, what or rx.pattern))
            if not self.pump(deadline):
                raise Fail("%s: QEMU exited (%s) waiting for %s" % (self.name, self.p.poll(), what or rx.pattern))

    def send(self, text):
        for ch in text.encode() if isinstance(text, str) else text:
            self.p.stdin.write(bytes([ch]))
            self.p.stdin.flush()
            t_end = time.monotonic() + 0.002
            while time.monotonic() < t_end:
                self.pump(t_end)

    def sh(self, cmd, timeout=120):
        """Run a shell command in the guest; returns its output (between markers) and exit code.
        The markers are printed with printf so that the echoed command line does not contain them."""
        self.n += 1
        n = self.n
        self.send("printf '@@B%%s@@\\n' %d; %s; printf '\\n@@E%%s@@ %%s\\n' %d $?\n" % (n, cmd, n))
        self.expect(r"@@B%d@@\r?\n" % n, timeout, "start of command %d" % n)
        start = self.pos
        m = self.expect(r"@@E%d@@ (\d+)\r?\n" % n, timeout, "end of command %d (%s)" % (n, cmd[:60]))
        body = bytes(self.out[start:self.pos - len(m.group(0))]).decode(errors="replace").replace("\r", "")
        # the guest kernel prints to the same console (loglevel=7): drop its messages, e.g.
        # "[   28.27] cut (439) used greatest stack depth: 13248 bytes left" between "28.25" and the end
        # marker (a message in the middle of a line keeps that line's newline)
        body = KMSG.sub(lambda k: "" if k.start() == 0 or body[k.start() - 1] == "\n" else k.group(1), body)
        return body.strip("\n"), int(m.group(1))

    def find_after(self, since, rx, timeout):
        """Search the output after `since` for rx, reading QEMU's output for up to timeout s;
        does not move the expect position. None if not there."""
        rx = re.compile(rx)
        deadline = time.monotonic() + timeout
        while True:
            m = rx.search(bytes(self.out[since:]))
            if m or time.monotonic() > deadline:
                return m
            self.pump(deadline)

    def esc(self, c):
        self.send(ESC + c.encode())

    def stop(self, linger=0.3):
        end = time.monotonic() + linger
        while time.monotonic() < end and self.pump(end):
            pass
        try:
            os.killpg(self.p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()
        self.logf.close()
        if self in LIVE:
            LIVE.remove(self)


# ------------------------------------------------------------------------------------------------
# Guest workload and checks

CHECK = ("echo T0 $(cut -d' ' -f1 /proc/uptime); echo PIDS $(cat /tmp/w/cnt.pid) $(cat /tmp/w/log.pid) $(cat /tmp/w/fp.pid) "
         "$(cat /tmp/w/fpb.pid 2>/dev/null); "
         "for p in $(cat /tmp/w/cnt.pid /tmp/w/log.pid /tmp/w/fp.pid /tmp/w/fpb.pid 2>/dev/null); do kill -0 $p || echo DEAD $p; done; "
         "echo CNT $(cat /tmp/w/cnt); "
         "echo T1 $(cut -d' ' -f1 /proc/uptime); "
         "sha256sum -c /tmp/w/blob.sum >/dev/null && echo RAMSUM_OK; echo T2 $(cut -d' ' -f1 /proc/uptime); "
         "sync; echo 3 > /proc/sys/vm/drop_caches; sha256sum -c /tmp/w/dblob.sum >/dev/null && echo DISKSUM_OK; "
         "echo T3 $(cut -d' ' -f1 /proc/uptime); "
         "awk 'NR!=$1{b++} END{print \"LOG\", NR, b+0}' /mnt/log.txt; "
         "echo FP $(cat /tmp/w/fp) $(cat /tmp/w/fperr 2>/dev/null | wc -l); "
         "echo WARN $(dmesg | grep -c -i -E -f /tmp/w.re); "
         "dmesg | grep -i -E -f /tmp/w.re | tail -n 3 | sed 's/^/WARNL /'; "
         "echo TOKEN $(cat /tmp/w/token); echo T4 $(cut -d' ' -f1 /proc/uptime)")

def _chunks(t, n):
    return [t[i:i + n] for i in range(0, len(t), n)]


SETUP = [
    # only kernel errors and worse on the console (loglevel=7 on the command line is for the boot):
    # with several CPUs a kernel message and a command's output mix character by character
    # ("[   16.79] sDISKSUM_OKha256sum (217) used greatest stack depth"). Warnings still count: the
    # check greps the kernel log (GUEST_WARN)
    "dmesg -n 4",
    # the check as a script in the guest (typing it on the console each time costs ~20 s in TCG)
    # (in pieces: long console lines lose characters)
    "rm -f /tmp/w.b64",
] + ["echo %s >> /tmp/w.b64" % _p for _p in _chunks(base64.b64encode(CHECK.replace("; ", "\n").encode()).decode(), 200)] + [
    "base64 -d /tmp/w.b64 > /tmp/w.check",
    # the kernel-log pattern of CHECK, base64 so that the echoed command line does not contain the
    # words the host treats as fatal
    "echo " + base64.b64encode(GUEST_WARN.encode()).decode() + " | base64 -d > /tmp/w.re",
    # data in RAM (tmpfs) and on the disk, with their sums
    "mkdir -p /tmp/w && dd if=/dev/urandom of=/tmp/w/blob bs=1024 count=2048 2>/dev/null && "
    "sha256sum /tmp/w/blob > /tmp/w/blob.sum && echo {TOKEN} > /tmp/w/token",
    "mount | grep -q ' /mnt ' || mount /dev/vda /mnt; dd if=/dev/urandom of=/mnt/dblob bs=1024 count=256 "
    "2>/dev/null && sync && sha256sum /mnt/dblob > /tmp/w/dblob.sum && rm -f /mnt/log.txt /mnt/cycles.txt /mnt/clone.txt",
    # counter in RAM, 2 per second
    # (results are replaced atomically with mv: a check reading during "echo > file" would see it empty)
    "(n=0; while :; do n=$((n+1)); echo $n > /tmp/w/cnt.t; mv /tmp/w/cnt.t /tmp/w/cnt; sleep 0.5; done) </dev/null >/dev/null 2>&1 & echo $! > /tmp/w/cnt.pid",
    # a file kept open on the disk: a line every 2 s through the same descriptor
    "(exec 3>>/mnt/log.txt; n=0; while :; do n=$((n+1)); echo $n >&3; sleep 2; done) </dev/null >/dev/null 2>&1 & "
    "echo $! > /tmp/w/log.pid",
    # floating point, checked by the guest itself
    "(while :; do r=$(awk 'BEGIN{s=0;for(i=0;i<5000;i++)s+=i*0.5;printf \"%.0f\", s}'); "
    "[ \"$r\" = 6248750 ] || echo \"$r\" >> /tmp/w/fperr; echo $r > /tmp/w/fp.t; mv /tmp/w/fp.t /tmp/w/fp; sleep 5; done) "
    "</dev/null >/dev/null 2>&1 & echo $! > /tmp/w/fp.pid",
    # the guest's answer to the host's HTTP request (host -> guest direction), served by inetd
    "echo '#!/bin/sh' > /tmp/w/resp.sh; echo 'read l' >> /tmp/w/resp.sh; "
    "echo 'printf \"HTTP/1.0 200 OK\\r\\n\\r\\nS1_GUEST %s %s\\n\" \"$(cat /tmp/w/token)\" \"$(cat /tmp/w/cnt)\"' "
    ">> /tmp/w/resp.sh; chmod +x /tmp/w/resp.sh && "
    "echo '8080 stream tcp nowait root /tmp/w/resp.sh resp.sh' > /tmp/w/inetd.conf && inetd /tmp/w/inetd.conf",
]


# --fp-busy (S2): a process that computes all the time, so that a snapshot almost always stops the guest
# in user mode with that process's floating-point registers live (the FPU, MXCSR and KERNEL_GS_BASE
# mutants of the VMM then show; with an idle guest the live registers belong to a shell that does
# not compute). It sums 1/i, whose last digits depend on every rounding, and compares each round
# with its first one; a difference goes to /tmp/w/fperr (counted by CHECK as a float error).
FP_BUSY = [
    "(nice -n 19 awk 'BEGIN{for(k=0;;k++){s=0;for(i=1;i<=200000;i++)s+=1/i;r=sprintf(\"%.17g\",s);"
    "if(k==0){ref=r;print r > \"/tmp/w/fpb.ref\";close(\"/tmp/w/fpb.ref\")}"
    "else if(r!=ref){print \"fpbusy\",k,r,ref >> \"/tmp/w/fperr\";close(\"/tmp/w/fperr\")}}}') "
    "</dev/null >/dev/null 2>&1 & echo $! > /tmp/w/fpb.pid",
]


class Guest:
    """Host-side expectations about the guest workload across sleeps.

    Time: while the guest runs, its uptime must advance like the host's clock; while it sleeps
    (from the hibernate command to the RESUMED line of the VMM, in this or a new instance) it must
    stand still. Each check compares the guest's uptime with the host time elapsed minus the time
    asleep since the previous reading."""

    def __init__(self, token):
        self.token = token
        self.pids = None
        self.cnt = 0
        self.log_lines = 0
        self.up_ref = None       # guest uptime at the last reading
        self.host_ref = None     # host time of that reading
        self.asleep = 0.0        # host seconds asleep since then
        self.sleep_start = None
        self.warn_base = None    # matching kernel log lines after boot (the command line has "watchdog")
        self.online = 1          # S3: CPUs the guest has online

    # host times are wall clock (time.time): the state survives between runs of the script
    def paused(self):
        self.sleep_start = time.time()

    def resumed(self):
        if self.sleep_start is not None:
            self.asleep += time.time() - self.sleep_start
            self.sleep_start = None

    def read_uptime(self, m):
        t0 = time.time()
        out, rc = m.sh("cut -d' ' -f1 /proc/uptime", timeout=60)
        t1 = time.time()
        return float(out.split()[-1]), (t0 + t1) / 2, t1 - t0

    def check(self, m, label):
        problems = []
        # 1. guest time against host time
        up, t_up, err = self.read_uptime(m)
        jump = expected = None
        if self.up_ref is not None:
            jump = up - self.up_ref
            expected = (t_up - self.host_ref) - self.asleep
            tol = 2.0 + err + 0.05 * max(expected, 0)
            if abs(jump - expected) > tol:
                problems.append("guest uptime moved %.2f s, expected %.2f s (+-%.1f; host %.1f s of which %.1f s asleep)"
                                % (jump, expected, tol, t_up - self.host_ref, self.asleep))
        self.up_ref, self.host_ref, self.asleep = up, t_up, 0.0
        # 2. a 2 s sleep of the guest takes ~2 s of host time (its timers fire, not early, not late)
        t0 = time.monotonic()
        m.sh("sleep 2", timeout=60)
        t_sleep = time.monotonic() - t0
        if not 1.95 <= t_sleep <= 2.0 + 3 * err + 2.0:
            problems.append("guest 'sleep 2' took %.2f s of host time" % t_sleep)
        # 3. workload and data
        t_start = time.monotonic()
        out, rc = m.sh("sh /tmp/w.check", timeout=300)
        t_cmd = time.monotonic() - t_start
        kv = {}
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0].isupper():
                kv.setdefault(parts[0], parts[1:])
        pids = kv.get("PIDS")
        if "DEAD" in kv:
            problems.append("process died: %s" % kv["DEAD"])
        if self.pids is None:
            self.pids = pids
        elif pids != self.pids:
            problems.append("PIDs %s, before %s" % (pids, self.pids))
        cnt = int((kv.get("CNT") or ["-1"])[0])
        if not cnt > self.cnt:
            problems.append("counter %d (before %d)" % (cnt, self.cnt))
        if "RAMSUM_OK" not in kv:
            problems.append("RAM data sha256")
        if "DISKSUM_OK" not in kv:
            problems.append("disk data sha256 (after drop_caches)")
        lg = [int(x) for x in (kv.get("LOG") or ["0", "1"])] + [1, 1]
        if lg[1] != 0 or lg[0] < self.log_lines:
            problems.append("open log file: %d lines, %d out of sequence (before %d)" % (lg[0], lg[1], self.log_lines))
        fp = kv.get("FP", ["?", "?"])
        if fp[0] != "6248750" or fp[1] != "0":
            problems.append("float loop %s" % fp)
        warn = int((kv.get("WARN") or ["-1"])[0])
        if self.warn_base is None:
            self.warn_base = warn
        elif warn != self.warn_base:
            problems.append("guest kernel warnings %d (was %d): %s" % (
                warn, self.warn_base, [l for l in out.splitlines() if l.startswith("WARNL")]))
        if (kv.get("TOKEN") or [""])[0] != self.token:
            problems.append("token %s, expected %s" % (kv.get("TOKEN"), self.token))
        self.cnt, self.log_lines = cnt, lg[0]
        try:  # where the check's time goes (guest seconds): processes, RAM sum, disk sum, the rest
            tt = [float(kv["T%d" % i][0]) for i in range(5)]
            parts = [round(tt[i + 1] - tt[i], 1) for i in range(4)]
        except (KeyError, ValueError, IndexError):
            parts = None
        res = dict(label=label, uptime=up, uptime_delta=jump, uptime_expected=expected, sleep2_s=round(t_sleep, 2),
                   counter=cnt, log_lines=lg[0], check_s=round(t_cmd, 1), check_parts_s=parts)
        if problems:
            raise Fail("%s: %s" % (label, "; ".join(problems)))
        log("%s: check OK (counter %d, log %d lines, sleep 2 = %.2f s host%s)" % (
            label, cnt, lg[0], t_sleep,
            "" if jump is None else ", guest time +%.2f s vs expected %.2f s" % (jump, expected)))
        return res


def http_to_guest(m, token, timeout=60):
    """Host -> guest request through the port forward; time until the guest's answer."""
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/" % m.fwd_port, timeout=10) as r:
                body = r.read().decode(errors="replace")
            if "S1_GUEST %s" % token in body:
                return time.monotonic() - t0, body.strip()
            last = body
        except Exception as e:  # connection reset while the guest is not answering yet
            last = repr(e)
        deadline = time.monotonic() + 0.05
        while time.monotonic() < deadline:
            m.pump(deadline)
        m.check_fatal()
    raise Fail("%s: no HTTP answer from the guest (%s)%s" % (m.name, last, vmm_probe(m)))


def vmm_probe(m, timeout=10):
    """After the guest stopped answering: is the VMM (and so the seL4 kernel under it) still alive? Its
    console command 'p' prints the VM exit counts and the state of every VCPU. Diagnosis only: the test
    has failed either way (docs/K2_REPORT.md: a guest that hangs vs a kernel that died)."""
    since = len(m.out)
    m.esc("p")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        m.pump(deadline)
        tail = bytes(m.out[since:])
        if re.search(rb"CLIENT_VMM\|INFO: [^\n]*VCPU [0-9]+: [^\n]*\n", tail) or re.search(rb"VM exits", tail):
            time.sleep(0.5)
            m.pump(time.monotonic() + 0.2)
            lines = [l.decode(errors="replace").strip() for l in bytes(m.out[since:]).splitlines() if b"VCPU" in l]
            log("%s: VMM answered its console after the guest went silent: %s" % (m.name, "; ".join(lines[-8:])))
            return "; the VMM still answers its console (kernel alive)"
    log("%s: VMM silent on its console too (%d s)" % (m.name, timeout))
    return "; the VMM is silent on its console too"


# ------------------------------------------------------------------------------------------------
# S3: a guest with several VCPUs (x2load from X2 in the guest's /root)

def smp_check(m, g, label):
    """Every CPU the guest had online is there and works: nproc, a pinned load with a checksum on each,
    timer interrupts taken on each during the load, the TSCs of all CPUs in order (x2load tsc)."""
    if m.a.vcpus <= 1:
        return {}
    out, rc = m.sh("/root/x2load cpus; /root/x2load irq; /root/x2load load 20000000; /root/x2load irq; "
                   "/root/x2load tsc 20", timeout=300)
    problems = []
    c = re.search(r"X2CPUS .*nproc=(\d+)", out)
    if not c or int(c.group(1)) != g.online:
        problems.append("online CPUs %s, expected %d" % (c and c.group(1), g.online))
    ld = re.search(r"X2LOAD_(OK|FAIL) cpus=(\d+) mask=(0x[0-9a-f]+)", out)
    if not ld or ld.group(1) != "OK" or int(ld.group(2)) != g.online:
        problems.append("load on every CPU: %s" % (ld and ld.group(0)))
    irq = [dict((int(k), int(v)) for k, v in re.findall(r"cpu(\d+):timer=(\d+)", l))
           for l in out.splitlines() if l.startswith("X2IRQ ")]
    if len(irq) != 2 or len(irq[1]) != g.online or any(irq[1][k] <= irq[0].get(k, 0) for k in irq[1]):
        problems.append("timer interrupts per CPU before/after the load: %s" % irq)
    ts = re.search(r"X2TSC_(OK|FAIL) cpus=(\d+) rounds=\d+ out_of_order=(\d+) worst_from_midpoint=(-?\d+) "
                   r"span_max=(\d+)", out)
    if not ts or ts.group(1) != "OK":
        problems.append("TSC across CPUs: %s" % ([l for l in out.splitlines() if l.startswith("X2TSC")][:4]))
    if problems:
        raise Fail("%s: %s" % (label, "; ".join(problems)))
    log("%s: %d CPUs online, load with checksum and timer interrupts on each, TSCs in order (worst %s ticks "
        "from the midpoint of a migration)" % (label, g.online, ts.group(4)))
    return dict(cpus_online=g.online, tsc_worst_ticks=int(ts.group(4)), tsc_span_max=int(ts.group(5)))


def cpu_unplug(m, g, cpu):
    """CPU `cpu` offline in the guest, then the VMM forbids the VCPU: it waits for a SIPI (S3)."""
    out, rc = m.sh("/root/x2load unplug %d" % cpu, timeout=120)
    if "X2UNPLUG_OK cpu=%d" % cpu not in out:
        raise Fail("%s: unplug CPU %d: %r" % (m.name, cpu, out[-300:]))
    g.online -= 1
    log("%s: CPU %d switched off (its VCPU waits for a SIPI)" % (m.name, cpu))


def cpu_plug(m, g, cpu):
    """The VMM allows the VCPU, the guest starts CPU `cpu` (INIT + SIPI) and runs a process on it."""
    out, rc = m.sh("/root/x2load plug %d" % cpu, timeout=120)
    if "X2PLUG_OK cpu=%d" % cpu not in out:
        raise Fail("%s: plug CPU %d: %r" % (m.name, cpu, out[-300:]))
    g.online += 1
    log("%s: CPU %d switched on again (INIT + SIPI after the wake)" % (m.name, cpu))


def boot(a, name, store, disk, token, host_http):
    m = Machine(a, name, store, disk, "boot")
    profile_line(m)
    m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
    timer_mode_check(m)
    m.expect(r"login: ", 600, "login prompt")
    m.send("root\n")
    m.expect(r"# ", 60)
    g = Guest(token)
    g.online = a.vcpus
    for cmd in SETUP + (FP_BUSY if a.fp_busy else []):
        out, rc = m.sh(cmd.replace("{TOKEN}", token), timeout=180)
        if rc != 0:
            raise Fail("setup failed (%d): %s\n%s" % (rc, cmd, out))
    out, rc = m.sh("wget -q -T 10 -O - http://10.0.2.2:%d/boot" % host_http.port, timeout=60)
    if "S1_HOST_" not in out:
        raise Fail("guest -> host HTTP before any sleep: %r" % out)
    # the first check only after every workload process has produced its first result (on a
    # loaded server the first awk of the float loop can take tens of seconds in TCG)
    deadline = time.monotonic() + 300
    while "READY" not in m.sh("test -s /tmp/w/fp && test -s /tmp/w/cnt && test -s /mnt/log.txt && "
                              "{ test ! -e /tmp/w/fpb.pid || test -s /tmp/w/fpb.ref; } && echo READY")[0]:
        if time.monotonic() > deadline:
            raise Fail("workload did not start in 300 s")
        time.sleep(3)
    g.check(m, "%s after boot" % name)
    smp_check(m, g, "%s after boot" % name)
    return m, g


PROFILE_LINE = r"UNO_S4 CPU profile (\S+) v(\d+) hash 0x([0-9a-f]{16}) [^\n]*: host covers it"


def profile_line(m):
    """S4: the VMM names the guest's CPU profile at start; it is one the VMM build knows, with its hash."""
    p = m.expect(PROFILE_LINE, 120, "CPU profile line")
    name, ver, h = p.group(1).decode(), int(p.group(2)), int(p.group(3), 16)
    known = {(q["name"], q["version"]): cpuprof.profile_hash(q) for q in cpuprof.load()}
    if known.get((name, ver)) != h:
        raise Fail("%s: CPU profile %s v%d hash %016x is not cpuprof/profiles' (%s)" % (m.name, name, ver, h, known))
    want = getattr(m.a, "prof", {}).get("name")
    if want and want != name:
        raise Fail("%s: CPU profile %s, asked for %s" % (m.name, name, want))
    m.profile = name
    return name


def hibernate(m, g):
    """Ctrl-] h: the VMM writes the snapshot into the store; returns the VMM's numbers."""
    g.paused()
    since = len(m.out)
    m.esc("h")
    mm = m.expect(r"UNO_S1 HIBERNATED seq=(\d+) ", 120, "hibernate")
    if m.a.vmx_deadline:  # deadline exits from here on are the woken guest's (in-place wakes)
        m.dl_exits = deadline_read(m, "%s hibernate" % m.name)[1]
    sv = m.find_after(since, rb"UNO_S1 saved: state (\d+) us, pages (\d+) us \((\d+) of (\d+) stored, (\d+) KiB\), "
                             rb"total (\d+) us", 5)
    return dict(seq=int(mm.group(1)), bytes=int(sv.group(5)) * 1024 if sv else 0, pages=int(sv.group(3)) if sv else None,
                save_us=int(sv.group(6)) if sv else None)


DL_STATS = re.compile(rb"guest timer: deadline on VMEnter, (\d+) deadlines passed, (\d+) deadline exits \(late (\d+) TSC "
                      rb"ticks on average\), (\d+) timer WriteVMCS")


def timer_mode_check(m):
    """--vmx-deadline (S3): the VMM was built for guest deadlines on VMEnter (its start line)."""
    if not m.a.vmx_deadline:
        return
    t = re.search(rb"UNO_S1 guest timer: ([^\r\n]*)", bytes(m.out))
    if not t or t.group(1) != b"deadline on VMEnter":
        raise Fail("%s: the VMM's guest timer is %r, expected deadlines on VMEnter" % (m.name, t and t.group(1)))


def deadline_read(m, label):
    """The VMM's deadline counters (Ctrl-] p): passed, exits, average lateness, timer WriteVMCS."""
    since = len(m.out)
    m.esc("p")
    d = m.find_after(since, DL_STATS, 30)
    if not d:
        raise Fail("%s: no deadline statistics from the VMM (Ctrl-] p)" % label)
    return [int(x) for x in d.groups()]


def deadline_check(m, label):
    """--vmx-deadline (S3): after a wake the guest's timer runs on deadlines passed with VMEnter: the
    VMM's counters show more deadline exits than at the hibernate (or start) and no WriteVMCS for the
    timer."""
    sets, exits, late, writes = deadline_read(m, label)
    prev = getattr(m, "dl_exits", 0)
    m.dl_exits = exits
    if writes != 0 or exits <= prev:
        raise Fail("%s: guest timer not on VMEnter deadlines after the wake: %d deadline exits (before %d), "
                   "%d timer WriteVMCS" % (label, exits, prev, writes))
    return dict(dl_exits=exits - prev, dl_late_tsc=late, dl_sets=sets)


def woke(m, g, label, host_http, wget=True):
    """After 'UNO_S1 RESUMED': HTTP host -> guest (time to first answer), checks, guest -> host."""
    t_res = time.monotonic()
    rs = m.expect(r"UNO_S1 restored: checks (\d+) us, RAM (\d+) us \((\d+) pages loaded now, (\d+) chunks verified\), "
                  r"devices\+VCPU (\d+) us, total (\d+) us; TSC here vs guest (-?\d+) ppm; unmap before lazy (\d+) us",
                  60, "restore numbers")
    m.expect(r"UNO_S1 RESUMED (\w+) ([\w-]+) seq=(\d+)[^\r\n]*\r?\n", 30, "resumed")
    g.resumed()
    since = m.pos
    t_http, body = http_to_guest(m, g.token)
    net = m.find_after(since, rb"UNO_S1 first guest network packet (\d+) us after resume, (\d+) us after the restore "
                             rb"started; pages loaded on demand so far: (\d+)\r?\n", 5)
    res = g.check(m, label)
    res.update(smp_check(m, g, label))
    if m.a.vmx_deadline:
        res.update(deadline_check(m, label))
    if wget:
        out, rc = m.sh("wget -q -T 10 -O - http://10.0.2.2:%d/%s" % (host_http.port, label.replace(" ", "_")), 60)
        if "S1_HOST_" not in out:
            raise Fail("%s: guest -> host HTTP after wake: %r" % (label, out))
    res.update(restore_total_us=int(rs.group(6)), restore_ram_us=int(rs.group(2)), pages_loaded_now=int(rs.group(3)),
               chunks_verified=int(rs.group(4)), tsc_ppm=int(rs.group(7)), unmap_us=int(rs.group(8)),
               http_first_answer_s=round(t_http, 3),
               first_net_us=int(net.group(1)) if net else None,
               first_net_from_restore_us=int(net.group(2)) if net else None,
               pages_on_demand_at_net=int(net.group(3)) if net else None)
    log("%s: woke; restore %d us (RAM %d us), first guest packet %s us after resume (%s pages on demand), "
        "host HTTP answered in %.2f s (emulator)" % (label, res["restore_total_us"], res["restore_ram_us"],
                                                      res["first_net_us"], res["pages_on_demand_at_net"], t_http))
    return res


def wake_new(a, name, store, disk, mode, g, host_http, wget=True):
    m = Machine(a, name, store, disk, mode)
    profile_line(m)
    m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
    timer_mode_check(m)
    m.expect(r"UNO_S1 WAKE start", 30)
    return m, woke(m, g, name, host_http, wget)


def host_disk_check(a, disk, expect):
    """Files on the guest's disk read on the host (mtools), after QEMU stopped."""
    for path, want in expect.items():
        r = subprocess.run(["mtype", "-i", disk + "@@1M", "::" + path], capture_output=True,
                           env=dict(os.environ, MTOOLS_SKIP_CHECK="1"))
        got = r.stdout.decode(errors="replace")
        if not want(got):
            raise Fail("host check of %s:%s failed: %r" % (disk, path, got[-200:]))


# ------------------------------------------------------------------------------------------------

def scenario(a, host_http):
    res = {"steps": []}
    token = secrets.token_hex(6)
    store, disk = os.path.join(a.out, "store-A.bin"), os.path.join(a.out, "disk-A.img")
    new_store(store)
    a.mkdisk_fn(disk)

    # -- instance A: boot, sleep/wake in place
    m, g = boot(a, "A", store, disk, token, host_http)
    last = a.vcpus - 1
    for mode in ("e", "l"):
        if last and mode == "l":
            cpu_unplug(m, g, last)  # S3: a VCPU waiting for a SIPI in the snapshot
        hb = hibernate(m, g)
        m.esc("x")
        m.expect(r"UNO_S1 DESTROYED", 30)
        time.sleep(1)
        m.esc(mode)
        r = woke(m, g, "A in-place %s" % ("eager" if mode == "e" else "lazy"), host_http)
        r.update(hibernate=hb)
        res["steps"].append(r)
        if last and mode == "l":
            cpu_plug(m, g, last)
            smp_check(m, g, "A in-place lazy, CPU %d on again" % last)
    if last:
        cpu_unplug(m, g, last)  # snap-A (new instances, clones) has a VCPU waiting for a SIPI
    hb = hibernate(m, g)
    m.stop()
    g_at_snap_a = copy.deepcopy(g)
    info, bad = s1fmt.parse(open(store, "rb").read(), SNAP_OFF, check_data=True)
    if bad:
        raise Fail("snapshot format check (host side): %s" % bad)
    log("A hibernated: seq %d, %d pages, %d KiB; format checked on the host with every chunk hash (%s)"
        % (info["seq"], info["pages_stored"], info["total_size"] // 1024, ", ".join(info["records"])))
    res["format"] = info
    res["steps"].append(dict(label="A hibernate", hibernate=hb))
    snap_a, disk_a = os.path.join(a.out, "snap-A.bin"), os.path.join(a.out, "disk-A-snap.img")
    copy_file(store, snap_a)
    copy_file(disk, disk_a)

    # -- new instances from A's snapshot: eager, then lazy (they also continue the lineage)
    m, r = wake_new(a, "A-wake-eager", store, disk, "eager", g, host_http)
    res["steps"].append(r)
    if last:
        cpu_plug(m, g, last)  # a VCPU of a new instance started by the guest after the wake
        smp_check(m, g, "A-wake-eager, CPU %d on again" % last)
    hb = hibernate(m, g)
    m.stop()
    m, r = wake_new(a, "A-wake-lazy", store, disk, "lazy", g, host_http)
    res["steps"].append(r)
    hb = hibernate(m, g)
    m.stop()

    # -- clones B and C from the same snapshot (snap-A), each on its own copy of the disk
    clones = {}
    for cname, mode in (("B", "eager"), ("C", "lazy")):
        st, dk = os.path.join(a.out, "store-%s.bin" % cname), os.path.join(a.out, "disk-%s.img" % cname)
        copy_file(snap_a, st)
        copy_file(disk_a, dk)
        gc = copy.deepcopy(g_at_snap_a)  # what the guest was when snap-A was taken
        m, r = wake_new(a, "clone-%s" % cname, st, dk, mode, gc, host_http)
        r["clone_counter_at_check"] = r["counter"]
        out, rc = m.sh("test -e /mnt/clone.txt && echo SEEN $(cat /mnt/clone.txt); "
                       "echo %s > /mnt/clone.txt; echo %s-%s > /tmp/w/token; sync; cat /mnt/clone.txt" % (cname, token, cname))
        if "SEEN" in out:
            raise Fail("clone %s sees another clone's file: %r" % (cname, out))
        gc.token = "%s-%s" % (token, cname)
        if last and cname == "B":
            cpu_plug(m, gc, last)
            smp_check(m, gc, "clone-B, CPU %d on again" % last)
        hbc = hibernate(m, gc)
        m.stop()
        clones[cname] = dict(store=st, disk=dk, guest=gc, wake=r)
        res["steps"].append(dict(r, hibernate=hbc))
    # both clones started from the same guest state
    if clones["B"]["guest"].pids != clones["C"]["guest"].pids:
        raise Fail("clones have different processes")
    # each clone wakes again from its own snapshot and sees only its own work
    for cname, mode in (("B", "lazy"), ("C", "eager")):
        c = clones[cname]
        m, r = wake_new(a, "clone-%s-again" % cname, c["store"], c["disk"], mode, c["guest"], host_http)
        out, rc = m.sh("cat /mnt/clone.txt; cat /tmp/w/token")
        if out.split() != [cname, "%s-%s" % (token, cname)]:
            raise Fail("clone %s after its own wake: %r" % (cname, out))
        m.stop()
        res["steps"].append(r)
        host_disk_check(a, c["disk"], {"/clone.txt": lambda s, cname=cname: s.strip() == cname,
                                       "/log.txt": log_contiguous})
    res["negative"] = negative(a, snap_a, disk_a)
    res["clones"] = "B and C woke from one snapshot (same processes, same counter start), each wrote its own file; " \
                    "after their own hibernate/wake each sees only its own file and token (guest and host checks)"
    return res


def negative(a, snap_src, disk_src):
    """Damaged or foreign snapshots are refused (fresh instance each): nothing of the guest runs,
    except in the lazy case, where the damage is found when the guest first touches it and the
    guest is stopped there."""
    import mmap

    def flip(buf, off, mask=0x01):
        buf[off] ^= mask

    def m_header(buf):
        flip(buf, SNAP_OFF + 200)

    def m_state(buf):
        secs, _ = s1fmt.sections(buf, SNAP_OFF)
        flip(buf, SNAP_OFF + secs[0][1] + 100, 0x40)

    def m_cpu(buf):
        flip(buf, SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["cpuid1_ecx"])
        s1fmt.rehash_header(buf, SNAP_OFF)

    def m_tsc(buf):
        o = SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["tsc_hz"]
        hz = struct.unpack_from("<Q", buf, o)[0]
        struct.pack_into("<Q", buf, o, hz * 105 // 100)
        s1fmt.rehash_header(buf, SNAP_OFF)

    def m_data_one(buf):
        _, chunks = s1fmt.sections(buf, SNAP_OFF)
        npg, doff = next(c for c in chunks if c[0])
        flip(buf, SNAP_OFF + doff + 123)

    def m_data_all(buf):
        _, chunks = s1fmt.sections(buf, SNAP_OFF)
        for npg, doff in chunks:
            if npg:
                flip(buf, SNAP_OFF + doff + 4096 * (npg - 1) + 77)

    def m_arch(buf):
        o = SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["arch"]
        other = b"x86_64-vmx" if bytes(buf[o:o + 10]) == b"x86_64-svm" else b"x86_64-svm"
        buf[o:o + 16] = other.ljust(16, b"\0")
        s1fmt.rehash_header(buf, SNAP_OFF)

    def m_version(buf):
        struct.pack_into("<H", buf, SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["version_major"], 2)
        s1fmt.rehash_header(buf, SNAP_OFF)

    def m_vcpus(buf):
        o = SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["num_vcpus"]
        n = struct.unpack_from("<I", buf, o)[0]
        struct.pack_into("<I", buf, o, n + 1 if n < 8 else n - 1)
        s1fmt.rehash_header(buf, SNAP_OFF)

    # S4: the CPU profile in the header (format 1.1) and the host coverage (docs/SNAPSHOT_CPU_PROFILE.md)
    with open(snap_src, "rb") as f:
        f.seek(SNAP_OFF)
        hdr = f.read(4096)
    hf = s1fmt.header_fields(hdr, 0)
    own = hdr[hf["cpu_profile"]:hf["cpu_profile"] + 32].rstrip(b"\0").decode()
    profiles = {p["name"]: p for p in cpuprof.load()}
    if own not in profiles:
        raise Fail("negative tests: the snapshot's CPU profile %r is not in cpuprof/profiles" % own)
    vendor = profiles[own]["host_vendor"]
    # another profile this VMM knows: of the same vendor if there is one; for the coverage test one the
    # stand's host cannot cover: on the Broadwell server (S2/S3) intel-skx-v1 (CLFLUSHOPT), on the AMD
    # TCG stand (S1) an Intel profile (vendor)
    other = sorted(n for n in profiles if n != own and profiles[n]["host_vendor"] == vendor) or \
        sorted(n for n in profiles if n != own)
    other = other[0]
    uncovered = "intel-skx-v1" if vendor == "GenuineIntel" and own != "intel-skx-v1" else \
        sorted(n for n in profiles if profiles[n]["host_vendor"] != vendor)[0]

    def m_profile(name, version=1, h=None, vendor_id=None):
        def mut(buf):
            o = SNAP_OFF + hf["cpu_profile"]
            buf[o:o + 32] = name.encode().ljust(32, b"\0")
            struct.pack_into("<I", buf, SNAP_OFF + hf["cpu_profile_version"], version)
            if h is not None:
                struct.pack_into("<Q", buf, SNAP_OFF + hf["cpu_profile_hash"], h)
            if vendor_id is not None:
                struct.pack_into("<I", buf, SNAP_OFF + hf["cpu_profile_vendor"], vendor_id)
            s1fmt.rehash_header(buf, SNAP_OFF)
        return mut

    def as_profile(name):
        p = profiles[name]
        return m_profile(name, p["version"], cpuprof.profile_hash(p), cpuprof.VENDORS[p["host_vendor"]])

    def m_profile_hash(buf):
        flip(buf, SNAP_OFF + hf["cpu_profile_hash"] + 3, 0x10)
        s1fmt.rehash_header(buf, SNAP_OFF)

    def m_minor(buf):
        struct.pack_into("<H", buf, SNAP_OFF + hf["version_minor"], 0)
        s1fmt.rehash_header(buf, SNAP_OFF)

    U = r"CPU_PROFILE_UNSUPPORTED: "
    no_sse42 = [(1, 0, REGS["ecx"], 0, 1 << 20)]
    xsave512 = [(0xd, 0, REGS["ecx"], 1, 512)]
    profile_cases = [
        ("snapshot format 1.0 (minor version 0), header re-hashed", m_minor, "eager",
         r"snapshot format 1\.0, this VMM reads 1\.1 only", None),
        ("CPU profile of the snapshot unknown to this VMM (uno-test-v9), header re-hashed",
         m_profile("uno-test-v9"), "eager", U + r"snapshot profile uno-test-v9 v1 is unknown to this VMM", None),
        ("CPU profile hash in the header damaged, header re-hashed", m_profile_hash, "eager",
         U + r"snapshot profile %s v1 hash 0x[0-9a-f]+, this VMM's" % re.escape(own), None),
        ("snapshot of another CPU profile (%s, its true hash), the VM runs %s" % (other, own), as_profile(other), "eager",
         U + r"snapshot profile %s v1, this VM was started with %s" % (re.escape(other), re.escape(own)), None),
        ("snapshot and VM on %s, which this host does not cover" % uncovered, as_profile(uncovered), "eager",
         U + r"(host lacks CPUID|profile %s is for)" % re.escape(uncovered), dict(prof=dict(name=uncovered))),
        ("host without a profile bit (CPUID 1 ECX bit 20, SSE4.2; test override of the host CPUID)", None, "eager",
         U + r"host lacks CPUID 0x1\.0 ECX bit 20 \(SSE4\.2\)", dict(prof=dict(overrides=no_sse42))),
        ("host XSAVE area smaller than the profile's (CPUID 0xD.0 ECX = 512; test override)", None, "eager",
         U + r"host XSAVE area 512 bytes \(CPUID 0xD\.0 ECX\), profile %s needs 576" % re.escape(own),
         dict(prof=dict(overrides=xsave512))),
        ("boot with a CPU profile unknown to this VMM (uno-none-v1)", None, "boot",
         U + r"profile uno-none-v1 v\d+ unknown to this VMM", dict(prof=dict(name="uno-none-v1"), boot=True)),
        ("boot on a host without a profile bit (SSE4.2, test override)", None, "boot",
         U + r"host lacks CPUID 0x1\.0 ECX bit 20", dict(prof=dict(overrides=no_sse42), boot=True)),
        ("boot with %s, which this host does not cover" % uncovered, None, "boot",
         U + r"(host lacks CPUID|profile %s is for)" % re.escape(uncovered), dict(prof=dict(name=uncovered), boot=True)),
    ]
    # more profiles this stand's host does not cover (--neg-uncovered; e.g. intel-bdw-v1 on a Haswell host: the
    # snapshot of a Broadwell+ node arriving on a Haswell node is refused, the manager cold-starts it)
    for name in (x for x in a.neg_uncovered.split(",") if x):
        if name not in profiles or name in (own, uncovered):
            raise Fail("--neg-uncovered %s: not a profile of cpuprof/profiles other than %s and %s" % (name, own, uncovered))
        want = U + r"(host lacks CPUID|profile %s is for)" % re.escape(name)
        profile_cases += [
            ("snapshot and VM on %s, which this host does not cover" % name, as_profile(name), "eager", want,
             dict(prof=dict(name=name))),
            ("boot with %s, which this host does not cover" % name, None, "boot", want,
             dict(prof=dict(name=name), boot=True))]

    extra = [("architecture of the other VMM (x86_64-svm <-> x86_64-vmx), header re-hashed", m_arch, "eager",
              r"snapshot of another VMM"),
             ("format version 2.0, header re-hashed", m_version, "eager", r"no snapshot \(magic/version")]
    cases = [("one header byte", m_header, "eager", r"header hash mismatch"),
             ("one byte of the state section", m_state, "eager", r"section 1 hash mismatch"),
             ("CPU fingerprint (CPUID 1 ECX bit 0), header re-hashed", m_cpu, "eager", r"CPUID 0x1\.0 differs"),
             # S5: refused before anything else (the state section still has the old rate): on a host
             # without TSC scaling as "TSC .. vs snapshot .. (N ppm > T ppm)" (the profile's code), on one with it by the
             # time state check
             ("guest TSC frequency +5 %, header re-hashed", m_tsc, "eager",
              r"CPU_PROFILE_UNSUPPORTED: TSC \d+ Hz vs snapshot \d+ Hz \(\d+ ppm > \d+ ppm\)|"
              r"guest time of the state section \(TSC \d+ Hz\) is not the header's"),
             ("one byte of guest RAM data, eager", m_data_one, "eager", r"data of chunk \d+ \(GPA 0x[0-9a-f]+\) is damaged"),
             ("one byte in every chunk of RAM data, lazy", m_data_all, "lazy", r"touched damaged chunk \d+")]
    if a.neg_extra:
        cases[1:1] = extra
    if a.vcpus > 1:
        cases[1:1] = [("number of VCPUs (header num_vcpus changed), header re-hashed", m_vcpus, "eager",
                       r"snapshot of a guest with \d+ VCPUs, this VM has %d" % a.vcpus)]
    cases = [c + (None,) for c in cases]
    cases = profile_cases if a.neg_profile_only else cases[:3] + profile_cases + cases[3:]
    out = []
    for i, (what, mutate, mode, want, opt) in enumerate(cases):
        opt = opt or {}
        st, dk = os.path.join(a.out, "neg.bin"), os.path.join(a.out, "neg-disk.img")
        copy_file(snap_src, st)
        copy_file(disk_src, dk)
        if mutate:
            with open(st, "r+b") as f:
                buf = mmap.mmap(f.fileno(), 0)
                mutate(buf)
                buf.flush()
                buf.close()
        m = Machine(a, "negative-%d" % (i + 1), st, dk, mode, fatal=False, prof=opt.get("prof"))
        if opt.get("boot"):
            # the VM must not start: the VMM refuses before guest_init, nothing of Linux runs
            m.expect(want, 120, what)
            start = m.pos
            if not m.find_after(start, rb"UNO_S4 VM not started", 30):
                raise Fail("negative test '%s': no 'UNO_S4 VM not started'" % what)
            if m.find_after(0, rb"UNO_S1 VMM ready|Linux version", 10):
                raise Fail("negative test '%s': the VM started" % what)
            m.stop()
            log("negative %d: %s -> refused (%s)" % (i + 1, what, want))
            out.append(dict(case=what, mode="boot", refused_with=want))
            continue
        m.expect(r"UNO_S1 VMM ready", 120)
        start = m.pos
        m.expect(want, 120, what)
        if not m.find_after(start, rb"UNO_S1 RESTORE FAILED", 30):
            raise Fail("negative test '%s': no 'UNO_S1 RESTORE FAILED'" % what)
        resumed = re.search(rb"UNO_S1 RESUMED", bytes(m.out[start:]))
        if resumed and mode != "lazy":
            raise Fail("negative test '%s': the guest was resumed" % what)
        # nothing of the guest may run afterwards: no answer on the network within 10 s
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/" % m.fwd_port, timeout=10).read()
            raise Fail("negative test '%s': the guest answered" % what)
        except Fail:
            raise
        except Exception:
            pass
        m.stop()
        log("negative %d: %s -> refused (%s)" % (i + 1, what, want))
        out.append(dict(case=what, mode=mode, refused_with=want))
    for f in ("neg.bin", "neg-disk.img"):
        os.remove(os.path.join(a.out, f))
    return out


def cpuid_view(a):
    """S4 test (a): the guest sees its CPU profile, not the host. The same guest boots once per QEMU -cpu
    model of --cpuid-cpus (on the stand QEMU's CPU is the "host" of seL4 and the VMM); every boot dumps
    the CPUID the guest reads (/root/cpuiddump, every leaf and subleaf) and the identity lines of its
    /proc/cpuinfo (vendor, family, model, stepping, microcode = IA32_BIOS_SIGN_ID, flags, caches, address
    sizes). All dumps must be equal. Leaves 0x15 / 0x16 carry the TSC frequency the VMM measured at this
    boot (a snapshot carries it; TSC scaling is separate work): compared without their values. The VMM
    also prints a few leaves of its host (UNO_S4 HOST CPUID): they must differ between the -cpu models,
    else the test shows nothing."""
    store, disk = os.path.join(a.out, "store-cpuid.bin"), os.path.join(a.out, "disk-cpuid.img")
    views = []
    for i, cpu in enumerate(x for x in a.cpuid_cpus.split(";") if x):
        new_store(store)
        a.mkdisk_fn(disk)
        m = Machine(a, "cpuid-%d" % (i + 1), store, disk, "boot", prof=dict(a.prof, flags=1), cpu=cpu)
        name = profile_line(m)
        m.expect(r"UNO_S1 VMM ready", 120, "VMM ready")
        host = sorted(set(x.decode() for x in re.findall(rb"UNO_S4 HOST CPUID ([^\r\n]*)", bytes(m.out))))
        vmm_view = [x.decode() for x in re.findall(rb"UNO_S4 (CPUID [^\r\n]*|MSR [^\r\n]*)", bytes(m.out))]
        m.expect(r"login: ", 600, "login prompt")
        m.send("root\n")
        m.expect(r"# ", 60)
        dump, rc = m.sh("/root/cpuiddump", 60)
        if rc != 0 or "CPUID_END" not in dump:
            raise Fail("%s: cpuiddump failed (%d): %r" % (m.name, rc, dump[-300:]))
        info, _ = m.sh("grep -E '^(vendor_id|cpu family|model|model name|stepping|microcode|cpuid level|flags|"
                       "address sizes|cache size|clflush size|cache_alignment|fpu|wp)[[:space:]]*:' /proc/cpuinfo | sort -u", 60)
        m.stop()
        lines = []
        for x in dump.splitlines():
            if not x.startswith("CPUID "):
                continue
            if x.startswith(("CPUID 00000015.", "CPUID 00000016.")):
                x = x.split()[1] + " <TSC frequency>"
            lines.append(x)
        views.append(dict(cpu=cpu, profile=name, host_cpuid=host, guest_cpuid=lines, guest_cpuinfo=info.splitlines(),
                          vmm_view=vmm_view))
        log("cpuid %d (-cpu %s): profile %s, %d CPUID lines" % (i + 1, cpu, name, len(lines)))
    with open(os.path.join(a.out, "cpuid-views.json"), "w") as f:
        json.dump(views, f, indent=1)
    first = views[0]
    for v in views[1:]:
        for k in ("guest_cpuid", "guest_cpuinfo"):
            if v[k] != first[k]:
                diff = [x for x in v[k] if x not in first[k]][:5] + ["/"] + [x for x in first[k] if x not in v[k]][:5]
                raise Fail("the guest's %s differs between -cpu %s and -cpu %s: %s" % (k, first["cpu"], v["cpu"], diff))
    hosts_differ = len(set(tuple(v["host_cpuid"]) for v in views)) == len(views)
    if not hosts_differ:
        raise Fail("the host CPUID of the -cpu models does not differ: the test shows nothing")
    log("cpuid: the guest's CPUID and /proc/cpuinfo are the same under %d different host CPUs (-cpu %s)"
        % (len(views), " | ".join(v["cpu"] for v in views)))
    return dict(cpuid_views=[dict(cpu=v["cpu"], profile=v["profile"], host_cpuid=v["host_cpuid"]) for v in views],
                guest_cpuid_lines=len(first["guest_cpuid"]), guest_cpuinfo=first["guest_cpuinfo"],
                same_guest_view=True, hosts_differ=hosts_differ)


def log_contiguous(s):
    lines = [x for x in s.split() if x]
    return lines and all(int(x) == i + 1 for i, x in enumerate(lines))


def cycles(a, host_http):
    """a.cycles hibernate -> wake-in-a-new-instance cycles. With --resume the next portion continues
    the same guest, store and disk from out/state.json (portions survive an interrupted session)."""
    store, disk = os.path.join(a.out, "store.bin"), os.path.join(a.out, "disk.img")
    state_f, rows_f = os.path.join(a.out, "state.json"), os.path.join(a.out, "cycles.json")
    if a.resume:
        st = json.load(open(state_f))
        g = Guest(st["token"])
        g.__dict__.update(st["guest"])
        first, seq = st["next_cycle"], st["seq"]
        rows = json.load(open(rows_f)) if os.path.exists(rows_f) else []
        log("resuming at cycle %d (snapshot seq %d)" % (first, seq))
    else:
        for f in (state_f, rows_f):
            if os.path.exists(f):
                os.remove(f)
        token = secrets.token_hex(6)
        new_store(store)
        a.mkdisk_fn(disk)
        m, g = boot(a, "boot", store, disk, token, host_http)
        hb = hibernate(m, g)
        m.stop()
        first, seq, rows = 1, hb["seq"], []
    for i in range(first, first + a.cycles):
        mode = "lazy" if i % 2 == 0 else "eager"
        t0 = time.monotonic()
        m, r = wake_new(a, "cycle-%03d-%s" % (i, mode), store, disk, mode, g, host_http, wget=(i % 10 == 0))
        out, rc = m.sh("echo %d >> /mnt/cycles.txt; sync; awk 'NR!=$1{b++} END{print \"CYC\", NR, b+0}' /mnt/cycles.txt" % i)
        if "CYC %d 0" % i not in out.splitlines():
            raise Fail("cycle %d: disk cycle log %r" % (i, out))
        if a.vcpus > 1:
            # S3: every third snapshot with the last CPU off (its VCPU waits for a SIPI); on again after
            # the next wake
            if g.online < a.vcpus:
                cpu_plug(m, g, a.vcpus - 1)
                smp_check(m, g, "cycle %d, CPU %d on again" % (i, a.vcpus - 1))
            elif i % 3 == 0:
                cpu_unplug(m, g, a.vcpus - 1)
        hb = hibernate(m, g)
        m.stop()
        if hb["seq"] != seq + 1:
            raise Fail("cycle %d: snapshot seq %d, expected %d" % (i, hb["seq"], seq + 1))
        seq = hb["seq"]
        r.update(cycle=i, mode=mode, cpus_at_snapshot=g.online, cycle_s=round(time.monotonic() - t0, 1), save_us=hb["save_us"],
                 snapshot_kib=hb["bytes"] // 1024)
        rows.append(r)
        log("cycle %d (%s) PASS in %.1f s" % (i, mode, r["cycle_s"]))
        with open(rows_f, "w") as f:
            json.dump(rows, f, indent=1)
        with open(state_f, "w") as f:
            json.dump(dict(token=g.token, next_cycle=i + 1, seq=seq, guest=g.__dict__), f, indent=1)
    host_disk_check(a, disk, {"/cycles.txt": log_contiguous, "/log.txt": log_contiguous})
    info, bad = s1fmt.parse(open(store, "rb").read(), SNAP_OFF, check_data=True)
    if bad:
        raise Fail("final snapshot format check: %s" % bad)
    return dict(cycles=rows, final_format=info, cycles_passed_total=len(rows))


TSC_LINE = re.compile(rb"UNO_S5 TSC guest (\d+) Hz, host (\d+) Hz: ratio 0x([0-9a-f]+) / 2\^(\d+)( \(TSC scaling\))?")


def tsc_line_check(m, since, label):
    """S5: the VMM's TSC line of the last restore: the ratio is the guest's rate / this host's (in the
    kernel's fixed point), scaling on exactly when they differ by more than 1 %."""
    t = None
    for t in TSC_LINE.finditer(bytes(m.out[since:])):
        pass
    if not t:
        raise Fail("%s: no 'UNO_S5 TSC' line from the VMM" % label)
    ghz, hhz, ratio, frac, on = int(t.group(1)), int(t.group(2)), int(t.group(3), 16), int(t.group(4)), bool(t.group(5))
    want_on = abs(hhz - ghz) * 100 > ghz
    want = (ghz << frac) / hhz if want_on else 1 << frac
    if on != want_on or abs(ratio - want) > 1 + want * 1e-9:
        raise Fail("%s: TSC ratio 0x%x / 2^%d (scaling %s) for guest %d Hz on host %d Hz, expected ~0x%x (%s)"
                   % (label, ratio, frac, on, ghz, hhz, int(want), want_on))
    log("%s: TSC guest %d Hz on host %d Hz (%+.2f %%): ratio %.6f%s" % (label, ghz, hhz, (hhz - ghz) * 100.0 / ghz,
                                                                         ratio / float(1 << frac), " (TSC scaling)" if on else ""))
    return dict(guest_tsc_hz=ghz, host_tsc_hz=hhz, tsc_ratio=ratio / float(1 << frac), tsc_scaling=on)


def rate_check(m, g, label, secs, tol=0.02):
    """S5: the guest's clock runs at the host's rate: guest uptime over `secs` s of host time, +-tol (and
    the reading error)."""
    up0, t0, e0 = g.read_uptime(m)
    end = time.monotonic() + secs
    while time.monotonic() < end:
        m.pump(end)
        m.check_fatal()
    up1, t1, e1 = g.read_uptime(m)
    rate = (up1 - up0) / (t1 - t0)
    slack = tol + (e0 + e1) / (t1 - t0)
    # the guest's time continues from here (Guest.check compares with this reading next time)
    g.up_ref, g.host_ref, g.asleep = up1, t1, 0.0
    if abs(rate - 1.0) > slack:
        raise Fail("%s: guest clock ran %.4f x the host's over %.1f s (allowed +-%.3f)" % (label, rate, t1 - t0, slack))
    log("%s: guest clock rate %.4f x the host's over %.1f s (+-%.3f)" % (label, rate, t1 - t0, slack))
    return dict(guest_clock_rate=round(rate, 4), rate_window_s=round(t1 - t0, 1))


def tsc_scaling(a, host_http):
    """S5 (docs/SNAPSHOT_CPU_PROFILE.md step 3): one guest, a chain of hosts with different TSC rates. The
    guest boots at --tsc-base Hz (QEMU tsc-frequency; under TCG the test QEMU of scripts/s5/build-qemu.sh
    makes the TSC tick at that rate) and keeps that rate for life: every snapshot carries it, every wake
    on a host at another rate needs the kernel to scale the guest's TSC (svm/0014 TSC_RATIO, vtx/0019 TSC
    multiplier). After each wake: the usual checks (Guest.check: uptime continues, sleep 2 takes 2 s, data,
    processes, no clocksource warning), the VMM's ratio, and the guest clock's rate over --tsc-rate-s s."""
    res = {"steps": []}
    base = a.tsc_base
    factors = [float(x) for x in a.tsc_factors.split(",") if x]
    cpu0 = a.cpu

    def cpu_at(f, scale=True):
        """QEMU -cpu of a host at f x the base rate (--tsc-base 0: the base is QEMU's default rate, the guest's
        rate from the first snapshot for the others); scale: with --tsc-scale-flag (TCG: +tsc-scale)"""
        if not base and f == 1.0:
            return cpu0
        return "%s%s,tsc-frequency=%d" % (cpu0, a.tsc_scale_flag if scale else a.tsc_noscale_flag,
                                          int(round((base or guest_hz[0]) * f)))
    guest_hz = [0]

    token = secrets.token_hex(6)
    store, disk = os.path.join(a.out, "store.bin"), os.path.join(a.out, "disk.img")
    new_store(store)
    a.mkdisk_fn(disk)
    a.cpu = cpu_at(1.0)
    m, g = boot(a, "T0-x1.000", store, disk, token, host_http)
    r = rate_check(m, g, "T0-x1.000 after boot", a.tsc_rate_s)
    r.update(label="T0 boot", factor=1.0)
    res["steps"].append(r)
    hb = hibernate(m, g)
    m.stop()
    hdr = s1fmt.parse(open(store, "rb").read(), SNAP_OFF)[0]
    guest_hz[0] = hdr["tsc_hz"]
    log("T0: the guest's TSC rate (snapshot header) %d Hz, VMM %s" % (guest_hz[0], hdr["arch"]))
    for i, f in enumerate(factors):
        mode = "eager" if i % 2 == 0 else "lazy"
        a.cpu = cpu_at(f)
        name = "T%d-x%.3f-%s" % (i + 1, f, mode)
        m = Machine(a, name, store, disk, mode)
        profile_line(m)
        m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 120, "VMM ready")
        timer_mode_check(m)
        m.expect(r"UNO_S1 WAKE start", 30)
        since = m.pos
        r = woke(m, g, name, host_http)
        r.update(tsc_line_check(m, since, name))
        r.update(rate_check(m, g, name, a.tsc_rate_s))
        r.update(factor=f, mode=mode)
        if i == 0:
            # in place on the same host: the ratio stays (the VCPU has it already)
            hb = hibernate(m, g)
            m.esc("x")
            m.expect(r"UNO_S1 DESTROYED", 30)
            time.sleep(1)
            since = len(m.out)
            m.esc("e")
            r2 = woke(m, g, name + " in-place eager", host_http)
            r2.update(tsc_line_check(m, since, name + " in-place"))
            r2.update(rate_check(m, g, name + " in-place", a.tsc_rate_s))
            res["steps"].append(r2)
        hb = hibernate(m, g)
        m.stop()
        r.update(hibernate=hb)
        res["steps"].append(r)
    host_disk_check(a, disk, {"/log.txt": log_contiguous})
    if a.tsc_no_neg:
        return res
    # refusals, each on a copy of the last snapshot, a fresh instance; nothing of the guest may run
    import mmap

    U = r"CPU_PROFILE_UNSUPPORTED: "
    # the largest ratio: SVM TSC_RATIO 8.32 (< 256), VT-x multiplier 16.48 (< 65536)
    big = 300 if hdr["arch"] == "x86_64-svm" else 70000

    def m_rate(k):
        def f(buf):
            o = SNAP_OFF + s1fmt.header_fields(buf, SNAP_OFF)["tsc_hz"]
            struct.pack_into("<Q", buf, o, int(struct.unpack_from("<Q", buf, o)[0] * k))
            s1fmt.rehash_header(buf, SNAP_OFF)
        return f
    m_rate_big = m_rate(big)

    # --tsc-base 0 (KVM without VT-x TSC scaling on the stand): QEMU cannot give a vCPU another TSC rate
    # (KVM refuses tsc-frequency), so the "other host" is the snapshot's header claiming a rate x1.3
    neg = [("host at x1.3 without TSC scaling (%s)" % (a.tsc_noscale_flag or "no +tsc-scale: no TscRateMsr"), None,
            cpu_at(1.3, scale=False),
            U + r"TSC \d+ Hz vs snapshot \d+ Hz \(\d+ ppm > \d+ ppm\), no TSC scaling on this host")
           if base else
           ("snapshot's rate x1.3 in the header (re-hashed), the stand's CPU has no VT-x TSC scaling", m_rate(1.3),
            cpu_at(1.0),
            U + r"TSC \d+ Hz vs snapshot \d+ Hz \(\d+ ppm > \d+ ppm\), no TSC scaling on this host"),
           ("guest rate x%d in the header (re-hashed): ratio beyond the hardware's" % big, m_rate_big, cpu_at(1.0),
            U + r"TSC \d+ Hz vs snapshot \d+ Hz \(\d+ ppm > \d+ ppm\): TSC ratio outside the hardware's")]
    res["negative"] = []
    for i, (what, mutate, cpu, want) in enumerate(neg):
        st, dk = os.path.join(a.out, "neg.bin"), os.path.join(a.out, "neg-disk.img")
        copy_file(store, st)
        copy_file(disk, dk)
        if mutate:
            with open(st, "r+b") as fh:
                buf = mmap.mmap(fh.fileno(), 0)
                mutate(buf)
                buf.flush()
                buf.close()
        a.cpu = cpu
        m = Machine(a, "T-negative-%d" % (i + 1), st, dk, "eager", fatal=False)
        m.expect(r"UNO_S1 VMM ready", 120)
        start = m.pos
        m.expect(want, 120, what)
        if not m.find_after(start, rb"UNO_S1 RESTORE FAILED", 30):
            raise Fail("negative test '%s': no 'UNO_S1 RESTORE FAILED'" % what)
        if re.search(rb"UNO_S1 RESUMED", bytes(m.out[start:])):
            raise Fail("negative test '%s': the guest was resumed" % what)
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/" % m.fwd_port, timeout=10).read()
            raise Fail("negative test '%s': the guest answered" % what)
        except Fail:
            raise
        except Exception:
            pass
        m.stop()
        log("TSC negative %d: %s -> refused (%s)" % (i + 1, what, want))
        res["negative"].append(dict(case=what, refused_with=want))
    for fn in ("neg.bin", "neg-disk.img"):
        os.remove(os.path.join(a.out, fn))
    a.cpu = cpu0
    return res


def summarize(rows, key):
    v = sorted(x[key] for x in rows if x.get(key) is not None)
    if not v:
        return None
    return dict(n=len(v), min=v[0], p50=v[len(v) // 2], p90=v[min(len(v) - 1, (len(v) * 9) // 10)], max=v[-1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--out", required=True)
    ap.add_argument("--mkdisk", required=True, help="sDDF mkvirtdisk")
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--accel", default="tcg", help="tcg (S1, nested SVM in TCG) or kvm (S2, nested VT-x)")
    ap.add_argument("--fp-busy", action="store_true", help="workload: + a process that computes all the time (FP_BUSY)")
    ap.add_argument("--neg-extra", action="store_true",
                    help="negative tests also: a snapshot of the other architecture's VMM, format version 2")
    ap.add_argument("--vmx-deadline", action="store_true",
                    help="S3: the VMM runs the guest's timer on deadlines passed with VMEnter; checked after every wake")
    ap.add_argument("--smp", type=int, default=1, help="S3: host cores of the machine (QEMU -smp)")
    ap.add_argument("--vcpus", type=int, default=1,
                    help="S3: VCPUs of the guest (the VMM's S3_NUM_VCPUS); > 1 adds the SMP checks")
    ap.add_argument("--neg-profile-only", action="store_true", help="negative: only the CPU profile cases (S4)")
    ap.add_argument("--profile", default="", help="S4: CPU profile of every VM (default: the VMM build's)")
    ap.add_argument("--neg-uncovered", default="",
                    help="negative: more CPU profiles (','-separated) this host does not cover, each refused on "
                         "restore and on boot (e.g. intel-bdw-v1 on a Haswell host)")
    ap.add_argument("--cpuid-cpus", default="host,+vmx;host,+vmx,family=6,model=86,stepping=3,host-cache-info=on,"
                    "model-id=UnoTest,phys-bits=42;Broadwell-v4,+vmx,+ss,+vme,+pdpe1gb",
                    help="cpuid: QEMU -cpu models separated by ';'")
    ap.add_argument("--tsc-base", type=int, default=2000000000, help="tsc: the first host's TSC rate (Hz)")
    ap.add_argument("--tsc-factors", default="1.1,0.9,1.3,0.7,1.005",
                    help="tsc: the hosts the guest wakes on in turn, as factors of --tsc-base")
    ap.add_argument("--tsc-rate-s", type=float, default=20, help="tsc: window of the guest clock rate check (s)")
    ap.add_argument("--tsc-no-neg", action="store_true", help="tsc: no refusal tests")
    ap.add_argument("--tsc-scale-flag", default=",+tsc-scale",
                    help="tsc: what -cpu gets for a host with TSC scaling (TCG SVM: +tsc-scale; KVM VT-x: '')")
    ap.add_argument("--tsc-noscale-flag", default="",
                    help="tsc: what -cpu gets for a host without TSC scaling (VT-x under KVM: ,-vmx-tsc-scaling)")
    ap.add_argument("mode", choices=["scenario", "cycles", "shell", "negative", "cpuid", "tsc"])
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--resume", action="store_true", help="cycles: continue from out/state.json")
    a = ap.parse_args()
    a.smp_args = ["-smp", str(a.smp)] if a.smp > 1 else []
    a.prof = dict(name=a.profile) if a.profile else {}
    os.makedirs(a.out, exist_ok=True)
    a.mkdisk_fn = lambda path: subprocess.run([a.mkdisk, path, "1", "512", "16777216", "GPT"], check=True,
                                              stdout=subprocess.DEVNULL)
    if a.mode == "shell":
        store, disk = os.path.join(a.out, "store.bin"), os.path.join(a.out, "disk.img")
        if not os.path.exists(store):
            new_store(store)
        if not os.path.exists(disk):
            a.mkdisk_fn(disk)
        act = os.environ.get("S1_ACTION", "boot")
        write_ctl(store, act)
        os.execvp(a.qemu, [a.qemu, "-machine", "pc", "-accel", a.accel, "-cpu", a.cpu] + a.smp_args + ["-m", "size=2G", "-nographic",
                           "-serial", "mon:stdio", "-vga", "none", "-kernel", a.kernel, "-initrd", a.img,
                           "-drive", "file=%s,format=raw,if=none,id=hd" % disk, "-device", "virtio-blk-pci,drive=hd,addr=0x3.0",
                           "-device", "virtio-net-pci,netdev=netdev0,addr=0x2.0", "-netdev", "user,id=netdev0",
                           "-object", "memory-backend-file,id=s1store,size=%d,mem-path=%s,share=on" % (STORE_SIZE, store),
                           "-device", "ivshmem-plain,memdev=s1store,addr=0x5.0"])
    host_http = HostHttp(secrets.token_hex(4))
    t0 = time.monotonic()
    ok, reason, res = True, "", {}
    signal.signal(signal.SIGALRM, lambda *x: (_ for _ in ()).throw(Fail("global timeout %d s" % a.timeout)))
    signal.alarm(int(a.timeout))
    try:
        if a.mode == "negative":
            res = dict(negative=negative(a, os.path.join(a.out, "snap-A.bin"), os.path.join(a.out, "disk-A-snap.img")))
        elif a.mode == "cpuid":
            res = cpuid_view(a)
        elif a.mode == "tsc":
            res = tsc_scaling(a, host_http)
        else:
            res = scenario(a, host_http) if a.mode == "scenario" else cycles(a, host_http)
    except Fail as e:
        ok, reason = False, str(e)
        for m in list(LIVE):
            m.stop(linger=3)  # the rest of the console after the failure goes into its log
    finally:
        signal.alarm(0)
        for p in subprocess.run(["pgrep", "-f", "s1store.*%s" % a.out], capture_output=True, text=True).stdout.split():
            try:
                os.kill(int(p), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
    rows = res.get("cycles") or res.get("steps") or []
    keys = ("restore_total_us", "restore_ram_us", "first_net_us", "first_net_from_restore_us", "http_first_answer_s",
            "pages_on_demand_at_net", "pages_loaded_now", "save_us", "cycle_s", "uptime_delta")
    summary = {k: summarize(rows, k) for k in keys}
    for mode in ("eager", "lazy"):
        sub = [r for r in rows if r.get("mode") == mode or mode in str(r.get("label", ""))]
        summary[mode] = {k: summarize(sub, k) for k in keys[:6]}
    res.update(ok=ok, reason=reason, wall_s=round(time.monotonic() - t0), summary=summary,
               note=("QEMU TCG emulation (-cpu %s, nested SVM), NOT hardware" % a.cpu if a.accel == "tcg" else
                     "QEMU + %s, nested VT-x (-cpu %s): emulator, NOT hardware" % (a.accel.upper(), a.cpu)))
    with open(os.path.join(a.out, "result-negative.json" if a.mode == "negative" else "result.json"), "w") as f:
        json.dump(res, f, indent=1, default=str)
    print(json.dumps(summary, indent=1), file=sys.stderr)
    passed = res.get("cycles_passed_total") if a.mode == "cycles" else None
    if a.mode == "cycles" and not ok and os.path.exists(os.path.join(a.out, "cycles.json")):
        passed = len(json.load(open(os.path.join(a.out, "cycles.json"))))
    log("%s %s%s" % ("PASS" if ok else "FAIL", reason,
                     "" if passed is None else " (%d cycles passed in total)" % passed))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
