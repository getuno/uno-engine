#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm D1: drive the D1 stand (d1/, docs/D1_REPORT.md) in QEMU TCG (-cpu EPYC,+svm,+npt).

One QEMU instance: the D1 image (seL4 with SVM + the D1 VMM + the D1 guest kernel), a disk (raw,
virtio-blk) and a user-mode network, as V5a. The VMM takes Ctrl-] + letter on the console as
commands (P power on, S statistics, E exec, M memory; see d1/client_vmm.c, d1/devices.c).

Parts (run in this order by "all"; each can be run alone, the guest boots once per run):
  power    reboot through ACPI --reboots times (each: the VMM reports it, resets the machine,
           the guest boots again in the same VMM; checks: fresh tmpfs, data on the disk kept, low
           uptime, ACPI S5 present), then poweroff (the VMM reports it and stays off; nothing boots
           by itself) and power-on from the console, then the VMM's counters
  vsock    exec over virtio-vsock (VMM -> guest agent): echo, exit code, stderr, big output (sum
           checked on the host), timeout, several connections at once, no leak in the VMM and in
           the guest after many connections, closing early
  mem      virtio-mem: grow and shrink the guest's memory on the fly in 2 MiB blocks, data in the
           remaining memory keeps its sum, unplug under load, blocks back to the VMM's pool
  rng      virtio-rng: the guest's hw_random is virtio_rng, /dev/hwrng gives fresh bytes from the VMM

stdlib only; run with python3 -I. Everything here is QEMU TCG emulation, NOT hardware.
"""
import argparse
import hashlib
import json
import os
import random
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import time

ESC = b"\x1d"
FATAL = re.compile(rb"(Kernel panic|KERNEL PANIC|MON\|ERROR|seL4 root server abort|Unhandled fault|"
                   rb"VCPU will not be resumed|LDR\|ERROR|BUG: |Oops|general protection fault|Call Trace|"
                   rb"CLIENT_VMM\|ERROR(?! \(lapic_write_icr_low)|UNO_D1 [A-Z ]*FAILED|rcu: INFO|soft lockup|"
                   rb"hung_task|unhandled SVM exit|VMEXIT_INVALID)[^\n]*\n")


def log(msg):
    print("[d1] %s" % msg, file=sys.stderr, flush=True)


class Fail(Exception):
    pass


def port_pick():
    rng = os.environ.get("UNO_VMM_PORT_RANGE", "42000-42299")
    lo, hi = (int(x) for x in rng.split("-"))
    ports = list(range(lo, hi + 1))
    random.shuffle(ports)
    for p in ports:
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            s.close()
            return p
        except OSError:
            s.close()
    raise SystemExit("no free port in " + rng)


class Machine:
    """One QEMU instance and its console."""

    def __init__(self, a, name):
        self.a, self.name = a, name
        self.logf = open(os.path.join(a.out, name + ".log"), "wb")
        cmd = [a.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", a.cpu, "-m", "size=2G", "-nographic",
               "-serial", "mon:stdio", "-vga", "none", "-kernel", a.kernel, "-initrd", a.img,
               "-drive", "file=%s,format=raw,if=none,id=hd" % a.disk,
               "-device", "virtio-blk-pci,drive=hd,addr=0x3.0",
               "-device", "virtio-net-pci,netdev=netdev0,addr=0x2.0",
               "-netdev", "user,id=netdev0"]
        self.t0 = time.monotonic()
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  bufsize=0, start_new_session=True)
        self.out = bytearray()
        self.pos = 0
        self.fatal_checked = 0
        self.n = 0
        log("%s: QEMU started" % name)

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
                raise Fail("%s: timeout (%d s) waiting for %s" % (self.name, timeout, what or rx.pattern))
            if not self.pump(deadline):
                raise Fail("%s: QEMU exited (%s) waiting for %s" % (self.name, self.p.poll(), what or rx.pattern))

    def absent(self, rx, seconds):
        """Nothing matching rx appears in the next `seconds` (does not move the position)."""
        rx = re.compile(rx.encode() if isinstance(rx, str) else rx)
        start = len(self.out)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.pump(deadline)
            self.check_fatal()
        m = rx.search(bytes(self.out[start:]))
        if m:
            raise Fail("%s: unexpected %r" % (self.name, m.group(0)))

    def send(self, text):
        for ch in text.encode() if isinstance(text, str) else text:
            self.p.stdin.write(bytes([ch]))
            self.p.stdin.flush()
            t_end = time.monotonic() + 0.002
            while time.monotonic() < t_end:
                self.pump(t_end)

    def sh(self, cmd, timeout=120):
        """Run a shell command in the guest; returns its output (between markers) and exit code."""
        self.n += 1
        n = self.n
        self.send("printf '@@B%%s@@\\n' %d; %s; printf '\\n@@E%%s@@ %%s\\n' %d $?\n" % (n, cmd, n))
        self.expect(r"@@B%d@@\r?\n" % n, timeout, "start of command %d" % n)
        start = self.pos
        m = self.expect(r"@@E%d@@ (\d+)\r?\n" % n, timeout, "end of command %d (%s)" % (n, cmd[:60]))
        body = bytes(self.out[start:self.pos - len(m.group(0))]).decode(errors="replace").replace("\r", "")
        return body.strip("\n"), int(m.group(1))

    def esc(self, c, line=None):
        self.send(ESC + c.encode() + (line.encode() + b"\n" if line is not None else b""))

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


def boot_login(m, timeout):
    t = time.monotonic()
    m.expect(r"login: ", timeout, "login prompt")
    m.send("root\n")
    m.expect(r"# ", 60, "shell prompt")
    # kernel messages off the console (they would mix with command output); the shell is up
    m.sh("dmesg -n 1", 60)
    return time.monotonic() - t


def check(cond, what, problems):
    if not cond:
        problems.append(what)
        log("CHECK FAILED: " + what)
    return cond


# ------------------------------------------------------------------------------------------------
# power: reboot and poweroff through ACPI

REBOOT_CMDS = ["reboot", "reboot -f", "echo b > /proc/sysrq-trigger", "reboot", "reboot"]


def kv(out):
    """KEY=value pairs from a command's output (kernel messages may be mixed in)."""
    return dict(re.findall(r"^([A-Z_0-9]+)=(\S*)$", out, re.M))


def guest_facts(m):
    out, _ = m.sh("echo UP=$(cut -d' ' -f1 /proc/uptime); echo S5=$(dmesg | grep -c 'ACPI: PM: (supports S0 S5)'); "
                  "test -e /tmp/d1mark && echo MARK=1 || echo MARK=0; echo DISK=$(cat /mnt/d1reboot.txt 2>/dev/null | wc -l)", 60)
    v = kv(out)
    return dict(uptime=float(v["UP"]), s5=int(v["S5"]), mark=v["MARK"] == "1", disk_lines=int(v["DISK"]))


def part_power(m, a, res):
    problems = []
    boots = 1
    f = guest_facts(m)
    check(f["s5"] >= 1, "ACPI S5 not supported by the guest (no \\_S5 / no ACPI power-off)", problems)
    m.sh("rm -f /mnt/d1reboot.txt; sync", 60)
    cycles = []
    for i in range(a.reboots):
        cmd = REBOOT_CMDS[i % len(REBOOT_CMDS)]
        token = secrets.token_hex(4)
        m.sh("echo %s > /tmp/d1mark; echo %s >> /mnt/d1reboot.txt; sync" % (token, token), 60)
        t0 = time.monotonic()
        m.send(cmd + "\n")
        ev = m.expect(r'UNO_D1 EVENT guest_shutdown code=2 kind=reboot source="([^"]+)" boot=(\d+)', 300,
                      "reboot event %d" % (i + 1))
        t_ev = time.monotonic() - t0
        rs = m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+) ", 60, "machine reset")
        pw = m.expect(r"UNO_D1 EVENT power_on boot=(\d+)\r?\n", 30, "power on")
        boots += 1
        check(int(pw.group(1)) == boots, "boot counter %s, expected %d" % (pw.group(1), boots), problems)
        t_login = boot_login(m, a.boot_timeout)
        f = guest_facts(m)
        ok = check(not f["mark"], "cycle %d: tmpfs marker survived the reboot" % (i + 1), problems)
        ok &= check(f["disk_lines"] == i + 1, "cycle %d: disk file has %d lines, expected %d" % (i + 1, f["disk_lines"], i + 1), problems)
        ok &= check(f["uptime"] < 600, "cycle %d: uptime %.0f s after reboot" % (i + 1, f["uptime"]), problems)
        ok &= check(f["s5"] >= 1, "cycle %d: S5 missing after reboot" % (i + 1), problems)
        c = dict(cycle=i + 1, cmd=cmd, source=ev.group(1).decode(), event_s=round(t_ev, 1), reset_ms=int(rs.group(1)),
                 login_s=round(t_login, 1), uptime=f["uptime"], ok=bool(ok))
        cycles.append(c)
        log("reboot %d/%d (%s): event after %.1f s (%s), reset %s ms, login after %.1f s, uptime %.1f s: %s"
            % (i + 1, a.reboots, cmd, t_ev, ev.group(1).decode(), int(rs.group(1)), t_login, f["uptime"], "OK" if ok else "FAIL"))
    # poweroff: reported, the machine stays off until P
    t0 = time.monotonic()
    m.send("poweroff\n")
    ev = m.expect(r'UNO_D1 EVENT guest_shutdown code=1 kind=poweroff source="([^"]+)" boot=(\d+)', 300, "poweroff event")
    t_ev = time.monotonic() - t0
    m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+) ", 60, "machine reset after poweroff")
    m.absent(r"power_on|login: |Linux version", a.off_wait)
    m.esc("S")
    st = m.expect(r"UNO_D1 STATS boots=(\d+) poweroffs=(\d+) reboots=(\d+) resets=(\d+) off=(\d+)\r?\n", 30, "stats (off)")
    check(st.group(5) == b"1", "VMM says the machine is on after poweroff", problems)
    m.esc("P")
    pw = m.expect(r"UNO_D1 EVENT power_on boot=(\d+)\r?\n", 30, "power on (P)")
    boots += 1
    t_login = boot_login(m, a.boot_timeout)
    f = guest_facts(m)
    check(not f["mark"] and f["disk_lines"] == a.reboots, "after power-on: marker %s, disk lines %d" % (f["mark"], f["disk_lines"]), problems)
    m.esc("S")
    st = m.expect(r"UNO_D1 STATS boots=(\d+) poweroffs=(\d+) reboots=(\d+) resets=(\d+) off=(\d+)\r?\n", 30, "stats")
    got = tuple(int(x) for x in st.groups())
    want = (boots, 1, a.reboots, a.reboots + 1, 0)
    check(got == want, "VMM counters %s, expected %s" % (got, want), problems)
    res["power"] = dict(reboots=cycles, poweroff=dict(source=ev.group(1).decode(), event_s=round(t_ev, 1),
                                                       login_after_power_on_s=round(t_login, 1)),
                        counters=dict(zip(("boots", "poweroffs", "reboots", "resets", "off"), got)),
                        problems=problems)
    log("poweroff: event after %.1f s (%s), stayed off %d s, power-on -> login %.1f s; counters %s"
        % (t_ev, ev.group(1).decode(), a.off_wait, t_login, got))
    return not problems


# ------------------------------------------------------------------------------------------------
# vsock: exec over virtio-vsock

def fnv(b):
    h = 0xcbf29ce484222325
    for x in b:
        h = ((h ^ x) * 0x100000001b3) & 0xffffffffffffffff
    return "%016x" % h


EXEC_RX = (r"UNO_D1 EXEC id=%d result=(\w[\w-]*) code=(-?\d+) out_len=(\d+) out_fnv=([0-9a-f]+) err_len=(\d+) "
           r"err_fnv=([0-9a-f]+) ms=(\d+) run_us=(\d+) head=(\S+)( bad_frames=1)?\r?\n")


def exec_parse(r):
    g = [x.decode() if x is not None else None for x in r.groups()]
    return dict(result=g[0], code=int(g[1]), out_len=int(g[2]), out_fnv=g[3], err_len=int(g[4]), err_fnv=g[5],
                ms=int(g[6]), run_us=int(g[7]), head=bytes.fromhex(g[8]) if g[8] != "-" else b"", bad=bool(g[9]))


def exec_result(m, eid, timeout):
    return exec_parse(m.expect(EXEC_RX % eid, timeout, "exec %d result" % eid))


def exec_results(m, ids, timeout):
    """Results of several execs running at once, in whatever order they finish."""
    start = m.pos
    deadline = time.monotonic() + timeout
    got = {}
    while True:
        buf = bytes(m.out[start:])
        for eid in ids:
            if eid not in got:
                r = re.search((EXEC_RX % eid).encode(), buf)
                if r:
                    got[eid] = (exec_parse(r), start + r.end())
        if len(got) == len(ids):
            m.pos = max(end for _, end in got.values())
            return {eid: e for eid, (e, _) in got.items()}
        m.check_fatal()
        if time.monotonic() > deadline:
            raise Fail("timeout waiting for exec results %s" % sorted(set(ids) - set(got)))
        m.pump(deadline)


def exec_cmd(m, eid, timeout_ms, cmd):
    m.esc("E", "%d %d %s" % (eid, timeout_ms, cmd))


def vsock_stats(m):
    m.esc("V")
    r = m.expect(r"UNO_D1 VSOCK (.*)\r?\n", 30, "vsock stats")
    return dict((k, int(v)) for k, v in re.findall(r"(\w+)=(\d+)", r.group(1).decode()))


def agent_facts(m):
    out, _ = m.sh("p=$(pidof uno-agent); echo AGENT=$p; echo FDS=$(ls /proc/$p/fd | wc -l); "
                  "echo KIDS=$(grep -l \"^PPid:[[:space:]]*$p\\$\" /proc/[0-9]*/status 2>/dev/null | wc -l); "
                  "echo SLEEPERS=$(pgrep -f 'sleep 6[0-9]' | wc -l); echo VSOCKDEV=$(test -c /dev/vsock && echo 1 || echo 0)", 60)
    v = kv(out)
    return dict(pid=v.get("AGENT", ""), fds=int(v["FDS"]), kids=int(v["KIDS"]), sleepers=int(v["SLEEPERS"]),
                dev=v["VSOCKDEV"] == "1")


def part_vsock(m, a, res):
    problems = []
    r = {}
    f0 = agent_facts(m)
    check(f0["pid"] != "" and f0["dev"], "no agent (%r) or no /dev/vsock" % f0["pid"], problems)
    out, _ = m.sh("dmesg | grep -c -i vsock; cat /sys/bus/virtio/devices/*/device", 60)
    log("guest: agent pid %s, %d fds; virtio device ids: %s" % (f0["pid"], f0["fds"], " ".join(out.split()[1:])))
    # 1. echo
    exec_cmd(m, 1, 10000, "echo hello")
    e = exec_result(m, 1, 120)
    check(e["result"] == "exit" and e["code"] == 0 and e["out_len"] == 6 and e["out_fnv"] == fnv(b"hello\n")
          and e["head"] == b"hello\n" and e["err_len"] == 0, "echo: %s" % e, problems)
    r["echo_ms"] = e["ms"]
    # 2. exit code, stderr
    exec_cmd(m, 2, 10000, "echo out; echo err >&2; exit 7")
    e = exec_result(m, 2, 120)
    check(e["result"] == "exit" and e["code"] == 7 and e["out_fnv"] == fnv(b"out\n") and e["err_fnv"] == fnv(b"err\n"),
          "exit code / stderr: %s" % e, problems)
    # 3. big output
    n = a.big_lines
    want = "".join("%d\n" % i for i in range(1, n + 1)).encode()
    exec_cmd(m, 3, 300000, "seq 1 %d" % n)
    e = exec_result(m, 3, 600)
    ok = check(e["result"] == "exit" and e["code"] == 0 and e["out_len"] == len(want) and e["out_fnv"] == fnv(want),
               "big output: %d bytes %s, expected %d %s" % (e["out_len"], e["out_fnv"], len(want), fnv(want)), problems)
    r["big"] = dict(bytes=e["out_len"], ms=e["ms"], ok=ok)
    log("big output: %d bytes in %d ms (%.0f KiB/s, emulator)" % (e["out_len"], e["ms"], e["out_len"] / 1024 / max(e["ms"], 1) * 1000))
    # 4. timeout: the agent kills the command
    t0 = time.monotonic()
    exec_cmd(m, 4, 2000, "echo started; sleep 61")
    e = exec_result(m, 4, 120)
    check(e["result"] == "timeout" and e["code"] == 9 and e["out_fnv"] == fnv(b"started\n"),
          "timeout: %s" % e, problems)
    r["timeout"] = dict(ms=e["ms"], run_us=e["run_us"], host_s=round(time.monotonic() - t0, 1))
    # 5. several at once
    ids = list(range(10, 10 + a.parallel))
    for i, eid in enumerate(ids):
        exec_cmd(m, eid, 60000, "sleep 1; seq %d %d" % (i, 3000 + 1000 * i))
    got = exec_results(m, ids, 300)
    for i, eid in enumerate(ids):
        e = got[eid]
        w = "".join("%d\n" % k for k in range(i, 3000 + 1000 * i + 1)).encode()
        check(e["result"] == "exit" and e["out_len"] == len(w) and e["out_fnv"] == fnv(w),
              "parallel %d: %s" % (eid, e), problems)
    st = vsock_stats(m)
    r["parallel"] = dict(n=len(ids), max_ms=max(x["ms"] for x in got.values()))
    # 6. abort from the VMM: RST, the agent kills the command
    exec_cmd(m, 20, 60000, "echo x; sleep 62")
    time.sleep(3)
    m.esc("K", "20")
    e = exec_result(m, 20, 60)
    check(e["result"] == "aborted", "abort: %s" % e, problems)
    time.sleep(2)
    # 7. the agent is not there: the guest refuses (RST)
    m.sh("kill $(pidof uno-agent); sleep 1", 60)
    exec_cmd(m, 21, 10000, "echo nobody")
    e = exec_result(m, 21, 60)
    check(e["result"] == "refused", "no agent: %s" % e, problems)
    m.sh("/root/uno-agent </dev/null >/dev/null 2>>/tmp/uno-agent.log & sleep 1", 60)
    f1 = agent_facts(m)
    # 8. many connections one after another: no leak in the VMM or in the guest
    t0 = time.monotonic()
    for k in range(a.leak_rounds):
        exec_cmd(m, 100 + k, 10000, "echo %d" % k)
        e = exec_result(m, 100 + k, 120)
        if not check(e["result"] == "exit" and e["out_fnv"] == fnv(b"%d\n" % k), "round %d: %s" % (k, e), problems):
            break
    r["rounds"] = dict(n=a.leak_rounds, s=round(time.monotonic() - t0, 1))
    # with a few aborted in the middle of output
    for k in range(3):
        exec_cmd(m, 200 + k, 60000, "while :; do echo spam; done")
        time.sleep(1.5)
        m.esc("K", "%d" % (200 + k))
        exec_result(m, 200 + k, 60)
    time.sleep(3)
    st = vsock_stats(m)
    f2 = agent_facts(m)
    check(st["conns"] == 0 and st["sessions"] == 0, "VMM still has %d connections, %d sessions" % (st["conns"], st["sessions"]), problems)
    check(f2["fds"] == f1["fds"] and f2["kids"] == 0 and f2["sleepers"] == 0,
          "guest agent: fds %d -> %d, children %d, sleepers %d" % (f1["fds"], f2["fds"], f2["kids"], f2["sleepers"]), problems)
    out, _ = m.sh("echo SPAM=$(pgrep -f 'echo spam' | wc -l)", 60)
    check(kv(out).get("SPAM") == "0", "aborted loops still running: %s" % out, problems)
    # 9. snapshot state of the devices: the vsock restore resets the connections, the guest gets
    # TRANSPORT_RESET; its listener survives it, a new exec works
    m.esc("Z")
    z = m.expect(r"UNO_D1 STATE SELFTEST (OK|FAIL) (.*)\r?\n", 30, "state self-test")
    check(z.group(1) == b"OK", "state self-test: %s" % z.group(0), problems)
    time.sleep(2)
    exec_cmd(m, 300, 10000, "echo after-reset")
    e = exec_result(m, 300, 120)
    st2 = vsock_stats(m)
    check(e["result"] == "exit" and e["out_fnv"] == fnv(b"after-reset\n") and st2["transport_resets"] >= 1,
          "exec after TRANSPORT_RESET: %s, resets %d" % (e, st2["transport_resets"]), problems)
    r["stats"] = st
    r["agent_before_after"] = [f1, f2]
    r["problems"] = problems
    res["vsock"] = r
    log("vsock: VMM %s" % st)
    return not problems


# ------------------------------------------------------------------------------------------------
# mem: virtio-mem

MEM_DONE = r"UNO_D1 MEM DONE requested=(\d+) plugged=(\d+) ms=(\d+) mapped_blocks=(\d+)\r?\n"


def mem_stats(m):
    m.esc("S")
    r = m.expect(r"UNO_D1 MEM (requested=.*)\r?\n", 30, "mem stats")
    return dict((k, int(v)) for k, v in re.findall(r"(\w+)=(\d+)", r.group(1).decode()))


def mem_total_kib(m):
    out, _ = m.sh("echo MT=$(awk '/^MemTotal:/{print $2}' /proc/meminfo); echo MF=$(awk '/^MemFree:/{print $2}' /proc/meminfo)", 60)
    v = kv(out)
    return int(v["MT"]), int(v["MF"])


def movable_used_mib(m):
    out, _ = m.sh("awk '/^Node .*zone +Movable/{z=1;next} /^Node/{z=0} z&&/ managed /{p=$2} z&&/nr_free_pages/{f=$2} "
                  "END{printf \"MOV=%d\\n\", (p-f)*4/1024}' /proc/zoneinfo", 60)
    return int(kv(out).get("MOV", "0"))


def mem_resize(m, mib, timeout, problems, label):
    t0 = time.monotonic()
    m.esc("M", "%d" % mib)
    m.expect(r"UNO_D1 MEM REQUEST requested=%d " % (mib << 20), 30, "mem request %d MiB" % mib)
    r = m.expect(MEM_DONE, timeout, "guest at %d MiB plugged (%s)" % (mib, label))
    req, plugged, ms, mapped = (int(x) for x in r.groups())
    check(req == plugged == mib << 20 and mapped * 2 == mib, "%s: requested %d plugged %d mapped %d blocks"
          % (label, req, plugged, mapped), problems)
    host_s = time.monotonic() - t0
    log("mem %s -> %d MiB: done in %d ms VMM time (%.1f s host), %d blocks mapped" % (label, mib, ms, host_s, mapped))
    return dict(to_mib=mib, ms=ms, host_s=round(host_s, 1), label=label)


def part_mem(m, a, res):
    problems = []
    steps = []
    out, _ = m.sh("dmesg | grep virtio_mem | head -12", 60)
    log("guest virtio_mem: " + " | ".join(l.split("] ", 1)[-1] for l in out.splitlines()[:12]))
    check("start address: 0x100000000" in out, "guest did not take the virtio-mem device", problems)
    mt0, mf0 = mem_total_kib(m)
    # 1. grow
    steps.append(mem_resize(m, 128, 600, problems, "grow"))
    mt1, _ = mem_total_kib(m)
    check(abs((mt1 - mt0) - 128 * 1024) <= 4096, "MemTotal %d -> %d KiB after +128 MiB" % (mt0, mt1), problems)
    # 2. data in the memory (tmpfs; movable pages go to the hot-plugged ZONE_MOVABLE first)
    out, rc = m.sh("mkdir -p /tmp/m && dd if=/dev/urandom of=/tmp/m/blob bs=1M count=%d 2>/dev/null && "
                   "sha256sum /tmp/m/blob > /tmp/m/blob.sum && echo OK=1" % a.mem_data_mib, 900)
    check(rc == 0 and "OK=1" in out, "writing %d MiB to tmpfs: %s" % (a.mem_data_mib, out), problems)
    # where the data is: pages of the Movable zone (= the hot-plugged memory) in use
    mov = movable_used_mib(m)
    check(mov >= a.mem_data_mib // 2, "only %d MiB in use in the hot-plugged (Movable) zone" % mov, problems)
    log("hot-plugged (Movable) zone: %d MiB in use with %d MiB of data written" % (mov, a.mem_data_mib))
    # 3. shrink with the data in place: the guest migrates it out of the blocks it gives back
    steps.append(mem_resize(m, 32, 900, problems, "shrink with data"))
    out, rc = m.sh("sha256sum -c /tmp/m/blob.sum >/dev/null && echo SUM=OK || echo SUM=BAD", 900)
    check(kv(out).get("SUM") == "OK", "data sum after shrinking: %s" % out, problems)
    m.esc("Z")
    z = m.expect(r"UNO_D1 STATE SELFTEST (OK|FAIL) (.*)\r?\n", 30, "state self-test")
    check(z.group(1) == b"OK" and b"vmem_plugged=33554432" in z.group(2), "state self-test: %s" % z.group(0), problems)
    mt2, _ = mem_total_kib(m)
    check(abs((mt2 - mt0) - 32 * 1024) <= 4096, "MemTotal %d -> %d KiB at 32 MiB" % (mt0, mt2), problems)
    # 4. under load: writers/readers checking their own sums, a float loop
    m.sh("rm -f /tmp/m/bad; (while :; do dd if=/dev/urandom of=/tmp/m/l1 bs=1M count=16 2>/dev/null; "
         "sha256sum /tmp/m/l1 > /tmp/m/l1.sum; sha256sum -c /tmp/m/l1.sum >/dev/null || echo BAD1 >> /tmp/m/bad; "
         "done) </dev/null >/dev/null 2>&1 & echo $! > /tmp/m/l1.pid; "
         "(while :; do r=$(awk 'BEGIN{s=0;for(i=0;i<20000;i++)s+=i*0.5;printf \"%.0f\", s}'); "
         "[ \"$r\" = 99995000 ] || echo BADF$r >> /tmp/m/bad; done) </dev/null >/dev/null 2>&1 & echo $! > /tmp/m/l2.pid", 60)
    time.sleep(5)
    for mib, label in ((192, "grow under load"), (16, "shrink under load"), (96, "grow under load"), (0, "shrink to 0 under load")):
        steps.append(mem_resize(m, mib, 900, problems, label))
        out, _ = m.sh("echo BAD=$(cat /tmp/m/bad 2>/dev/null | wc -l); kill -0 $(cat /tmp/m/l1.pid) $(cat /tmp/m/l2.pid) && echo LOAD=1", 120)
        v = kv(out)
        check(v.get("BAD") == "0" and v.get("LOAD") == "1", "%s: load %s" % (label, out), problems)
    m.sh("kill $(cat /tmp/m/l1.pid) $(cat /tmp/m/l2.pid); sleep 1; rm -f /tmp/m/l1 /tmp/m/l1.sum", 60)
    out, rc = m.sh("sha256sum -c /tmp/m/blob.sum >/dev/null && echo SUM=OK || echo SUM=BAD", 900)
    check(kv(out).get("SUM") == "OK", "data sum at the end: %s" % out, problems)
    mt3, _ = mem_total_kib(m)
    check(abs(mt3 - mt0) <= 4096, "MemTotal %d -> %d KiB at 0 MiB" % (mt0, mt3), problems)
    pat = "virtio_mem.*([Ff]ail|[Ee]rror)|BU[G]:|Oo[p]s|page allocation fail[u]re|WAR[N]ING:"
    out, _ = m.sh("echo WARN=$(dmesg | grep -c -E '%s'); dmesg | grep -E '%s' | head -3 | sed 's/^/KLOG /'" % (pat, pat), 60)
    check(kv(out).get("WARN") == "0", "guest kernel log: %s" % out, problems)
    st = mem_stats(m)
    check(st["mapped_blocks"] == 0 and st["pool_free_blocks"] == 128 and st["errors"] == 0 and st["plugged"] == 0,
          "VMM at the end: %s" % st, problems)
    res["mem"] = dict(steps=steps, memtotal_kib=[mt0, mt1, mt2, mt3], stats=st, problems=problems,
                      data_mib=a.mem_data_mib, movable_used_mib_before_shrink=mov)
    log("mem: VMM %s" % st)
    return not problems


# ------------------------------------------------------------------------------------------------
# rng: virtio-rng

def part_rng(m, a, res):
    problems = []
    out, _ = m.sh("echo CUR=$(cat /sys/class/misc/hw_random/rng_current); "
                  "dd if=/dev/hwrng of=/tmp/r1 bs=1024 count=64 2>/dev/null; dd if=/dev/hwrng of=/tmp/r2 bs=1024 count=64 2>/dev/null; "
                  "echo S1=$(sha256sum < /tmp/r1 | cut -c1-16); echo S2=$(sha256sum < /tmp/r2 | cut -c1-16); "
                  "echo LEN=$(cat /tmp/r1 | wc -c); echo DISTINCT=$(od -An -v -tu1 /tmp/r1 | tr -s ' ' '\\n' | sort -u | grep -c .)", 300)
    v = kv(out)
    check(v.get("CUR", "").startswith("virtio_rng"), "hw_random current: %s" % v.get("CUR"), problems)
    check(v.get("LEN") == "65536" and v.get("S1") != v.get("S2"), "two reads of /dev/hwrng: %s" % out, problems)
    check(int(v.get("DISTINCT", "0")) == 256, "byte values in 64 KiB: %s" % v.get("DISTINCT"), problems)
    m.esc("S")
    r = m.expect(r"UNO_D1 RNG offered=(\d) requests=(\d+) bytes=(\d+) failures=(\d+)\r?\n", 30, "rng stats")
    offered, reqs, nbytes, fails = (int(x) for x in r.groups())
    check(offered == 1 and nbytes >= 2 * 65536 and fails == 0, "VMM rng: %s" % r.group(0), problems)
    res["rng"] = dict(current=v.get("CUR"), vmm_requests=reqs, vmm_bytes=nbytes, problems=problems)
    log("rng: %s, VMM gave %d bytes in %d requests" % (v.get("CUR"), nbytes, reqs))
    return not problems


PARTS = {"power": part_power, "vsock": part_vsock, "mem": part_mem, "rng": part_rng}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--disk", required=True)
    ap.add_argument("--mkdisk", required=True, help="sDDF mkvirtdisk")
    ap.add_argument("--out", required=True)
    ap.add_argument("--boot-timeout", type=int, default=400)
    ap.add_argument("--reboots", type=int, default=5)
    ap.add_argument("--off-wait", type=int, default=15)
    ap.add_argument("--big-lines", type=int, default=200000)
    ap.add_argument("--parallel", type=int, default=6)
    ap.add_argument("--leak-rounds", type=int, default=40)
    ap.add_argument("--mem-data-mib", type=int, default=100)
    ap.add_argument("parts", nargs="+", choices=sorted(PARTS) + ["all"])
    a = ap.parse_args()
    parts = sorted(PARTS, key=list(PARTS).index) if "all" in a.parts else a.parts
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(a.disk):
        os.unlink(a.disk)
    subprocess.run([a.mkdisk, a.disk, "1", "512", "16777216", "GPT"], check=True, stdout=subprocess.DEVNULL)
    res = dict(parts=parts, cpu=a.cpu, started=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
    t0 = time.monotonic()
    m = Machine(a, "d1")
    ok = True
    try:
        res["first_login_s"] = round(boot_login(m, a.boot_timeout), 1)
        out, _ = m.sh("uname -r; head -c 64 /proc/cmdline", 60)
        log("guest up: %s" % out.replace("\n", " | "))
        for p in parts:
            log("--- %s ---" % p)
            r = PARTS[p](m, a, res)
            log("%s: %s" % (p, "PASS" if r else "FAIL"))
            res.setdefault("result", {})[p] = "PASS" if r else "FAIL"
            ok &= r
    except Fail as e:
        ok = False
        res["error"] = str(e)
        log("FAIL: %s" % e)
    finally:
        m.stop()
    res["total_s"] = round(time.monotonic() - t0, 1)
    res["pass"] = ok
    with open(os.path.join(a.out, "result.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("[d1] %s (%s) in %.0f s" % ("PASS" if ok else "FAIL", " ".join(parts), res["total_s"]))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
