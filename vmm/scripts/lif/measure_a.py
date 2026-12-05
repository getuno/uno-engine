#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""LIF-A: what a Linux VM of the engine costs per function call (docs/LIF_DESIGN.md §4).

Drives the D1 stand (QEMU, d1/, scripts/d1/d1_run.py) and measures, --runs times from a cold QEMU start:

  boot      QEMU start -> VMM power_on -> Linux banner -> the vsock exec agent answers (first `E` that
            returns result=exit; probes every 0.3 s) -> login prompt; i.e. "request -> a Linux that can run a command"
  exec      round-trip of exec over vsock (VMM console `E` -> UNO_D1 EXEC result): `true` (the pure
            host-call cost), `uname -a`, 64 KiB of output; --exec-n repeats each, min / p50 / max of the
            VMM's ms (connection -> result), the agent's run_us and the host wall time
  identity  `I 0xe` (new machine-id + DHCP + SSH host keys through the agent, CLONE_IDENTITY §6)
            --identity-n times: VMM ms and host wall until UNO_ID DONE
  memory    guest MemTotal/MemFree/MemAvailable, RSS of the agent, the guest RAM the VMM maps (256 MiB in
            d1/), the virtio-mem pool, and QEMU's RSS on the host (the whole emulated node, stand only)
  reboot    (--reboots N, off by default) guest `reboot` in the same VMM: reset -> agent answers again

Result: <out>/a.json (per run + min/p50/max), log of every QEMU in <out>/lif-a-<run>.log.
Every number carries the --label: on the dev machine it is QEMU TCG with nested SVM, an order of magnitude at best, NOT
hardware (the D1 VMM is an SVM stand: on Intel it also runs under TCG, only on a faster host).
stdlib only; run with python3 -I, e.g. `make lif-a` (Makefile, LIF_RUNS, LIF_LABEL).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "d1"))
from d1_run import Machine, Fail, boot_login, check, log, kv, exec_cmd, exec_result, exec_parse, EXEC_RX, FATAL  # noqa: E402
from d1_identity_check import DONE_RX  # noqa: E402

MARKERS = {
    "vmm_ready": rb"CLIENT_VMM is ready",            # the VMM takes console commands from here (first boot)
    "guest_start": rb"starting guest in long mode",
    "power_on": rb"UNO_D1 EVENT power_on",           # printed on reboots and P, not on the first boot
    "kernel_done": rb"Freeing unused kernel",       # the guest kernel hands over to /init (hvc0 starts late, no banner)
    "login_prompt": rb"login: ",
}


# Seen on the dev machine (TCG) right after a reboot of the guest, while its virtio-console driver re-probes: the VMM logs
# "virtio console TX vq not ready!" a few times and the guest boots on. Not caused by the measurement (nothing is
# sent to the guest console then); counted (vmm_console_tx_errors) instead of ending the run — report it as a VMM
# observation, not a measurement failure. Cause and fix 29.10: the serial virtualiser's notification reached the
# console's TX path while the rebooted guest was still bringing the queue up (v5/patches/libvmm/0010 makes that a
# quiet no-op, as RX already was); images from 29.10 on do not print the line, the tolerance stays for older ones.
TOLERATED = b"virtio console TX vq not ready"
FATAL_LIF = re.compile(FATAL.pattern.replace(rb"CLIENT_VMM\|ERROR(?! \(lapic_write_icr_low)",
                                             rb"CLIENT_VMM\|ERROR(?! \(lapic_write_icr_low| \(virtio_console_handle_tx)"))
assert FATAL_LIF.pattern != FATAL.pattern


class TimedMachine(Machine):
    """d1_run.Machine with --accel/--mem and the first-seen time of console markers (seconds from QEMU start)."""

    def __init__(self, a, name):  # same QEMU command as d1_run.Machine, accelerator and memory as options
        self.a, self.name = a, name
        self.seen = {}      # marker -> seconds from QEMU start
        self.seen_at = {}   # marker -> byte offset in self.out
        self.console_tx_errors = 0
        self.logf = open(os.path.join(a.out, name + ".log"), "wb")
        cmd = [a.qemu, "-machine", "pc", "-accel", a.accel, "-cpu", a.cpu, "-m", "size=" + a.mem, "-nographic",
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
        log("%s: QEMU started (-accel %s -cpu %s -m %s)" % (name, a.accel, a.cpu, a.mem))

    def pump(self, deadline):
        before = len(self.out)
        r = super().pump(deadline)
        if len(self.out) > before:
            new = bytes(self.out[max(0, before - 32):])
            for k, rx in MARKERS.items():
                if k not in self.seen:
                    mm = re.search(rx, new)
                    if mm:
                        self.seen[k] = round(time.monotonic() - self.t0, 2)
                        self.seen_at[k] = max(0, before - 32) + mm.end()
        return r

    def login(self, timeout):
        """Log in as root; works whether the login prompt is still ahead or was already passed over."""
        if "login_prompt" in self.seen and self.pos >= self.seen_at["login_prompt"]:
            self.send("\n")  # getty prints the prompt again
        return boot_login(self, timeout)

    def check_fatal(self):
        self.console_tx_errors += bytes(self.out[self.fatal_checked:]).count(TOLERATED)
        m = FATAL_LIF.search(bytes(self.out[max(0, self.fatal_checked - 200):]))
        self.fatal_checked = len(self.out)
        if m:
            raise Fail("%s: fatal marker %r" % (self.name, m.group(0).decode(errors="replace")))

    def since_start(self):
        return round(time.monotonic() - self.t0, 2)

    def qemu_rss_kib(self):
        try:
            with open("/proc/%d/status" % self.p.pid) as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except OSError:
            pass
        return None


def stats(xs):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    return dict(n=len(xs), min=xs[0], p50=xs[len(xs) // 2], max=xs[-1])


def wait_agent(m, eid_base, timeout, step=0.3):
    """Send `E … true` until the agent answers with result=exit; returns (seconds from QEMU start, tries)."""
    deadline = time.monotonic() + timeout
    if "vmm_ready" not in m.seen and "power_on" not in m.seen:  # the VMM takes console commands only once it runs
        m.expect(r"CLIENT_VMM is ready|UNO_D1 EVENT power_on boot=\d+", timeout, "VMM ready")
    tries = 0
    while time.monotonic() < deadline:
        tries += 1
        eid = eid_base + tries
        exec_cmd(m, eid, 5000, "true")
        try:
            e = exec_parse_any(m, eid, 8)
        except Fail as f:
            if "timeout" not in str(f):
                raise
            e = None
        if e and e["result"] == "exit":
            return m.since_start(), tries
        # not yet: no driver (busy), refused (no agent) or vmm-timeout
        end = time.monotonic() + step
        while time.monotonic() < end:
            m.pump(end)
            m.check_fatal()
    raise Fail("agent did not answer within %d s" % timeout)


BUSY_RX = r"UNO_D1 EXEC id=%d result=busy[^\n]*\n"


def exec_parse_any(m, eid, timeout):
    """Result of exec eid, or the VMM's `busy` refusal (no vsock driver yet) as result=busy."""
    rx = re.compile((r"(?:%s)|(?:%s)" % (EXEC_RX % eid, BUSY_RX % eid)).encode())
    r = m.expect(rx, timeout, "exec %d result or busy" % eid)
    if b"result=busy" in r.group(0):
        return dict(result="busy")
    return exec_parse(re.match((EXEC_RX % eid).encode(), r.group(0)))


def exec_timed(m, eid, cmd, timeout=120):
    t0 = time.monotonic()
    exec_cmd(m, eid, 30000, cmd)
    e = exec_result(m, eid, timeout)
    e["wall_ms"] = round((time.monotonic() - t0) * 1000, 1)
    return e


def guest_memory(m):
    out, _ = m.sh("awk '/^MemTotal:/{print \"MT=\"$2} /^MemFree:/{print \"MF=\"$2} /^MemAvailable:/{print \"MA=\"$2}' /proc/meminfo; "
                  "p=$(pidof uno-agent); echo AGENT_RSS=$(awk '/^VmRSS:/{print $2}' /proc/$p/status); "
                  "echo PROCS=$(ls -d /proc/[0-9]* | wc -l); echo UP=$(cut -d' ' -f1 /proc/uptime)", 60)
    v = kv(out)
    return dict(memtotal_kib=int(v.get("MT", 0)), memfree_kib=int(v.get("MF", 0)), memavail_kib=int(v.get("MA", 0)),
                agent_rss_kib=int(v.get("AGENT_RSS", 0) or 0), processes=int(v.get("PROCS", 0)), uptime_s=float(v.get("UP", 0)))


def one_run(a, i, res_runs):
    r = dict(run=i)
    problems = []
    m = TimedMachine(a, "lif-a-%d" % i)
    try:
        # --- boot: QEMU start -> the agent answers over vsock
        base = 100000 * i
        t_agent, tries = wait_agent(m, base, a.boot_timeout)
        r["boot"] = dict(agent_ready_s=t_agent, probes=tries, **{k + "_s": v for k, v in m.seen.items()})
        log("run %d: agent answers at %.1f s from QEMU start (%d probes; VMM ready %s, guest start %s, kernel done %s, login %s)"
            % (i, t_agent, tries, m.seen.get("vmm_ready"), m.seen.get("guest_start"), m.seen.get("kernel_done"), m.seen.get("login_prompt")))
        # the login prompt may come after the agent; wait for it and log in (guest-side readings need a shell)
        m.login(a.boot_timeout)
        r["boot"]["login_prompt_s"] = m.seen.get("login_prompt")
        out, _ = m.sh("uname -r", 60)
        r["guest_kernel"] = out.strip()
        # --- exec round-trips
        ex = {}
        eid = base + 10000
        for name, cmd in (("true", "true"), ("uname", "uname -a"), ("out64k", "head -c 65536 /dev/zero")):
            vals = []
            for k in range(a.exec_n):
                eid += 1
                e = exec_timed(m, eid, cmd)
                ok = e["result"] == "exit" and e["code"] == 0 and (name != "out64k" or e["out_len"] == 65536)
                check(ok, "exec %s #%d: %s" % (name, k, e), problems)
                vals.append(e)
            ex[name] = dict(vmm_ms=stats([e["ms"] for e in vals]), run_us=stats([e["run_us"] for e in vals]),
                            wall_ms=stats([e["wall_ms"] for e in vals]), out_len=vals[-1]["out_len"])
            log("run %d: exec %-6s VMM ms %s, agent run_us %s, host wall ms %s" % (i, name, ex[name]["vmm_ms"], ex[name]["run_us"], ex[name]["wall_ms"]))
        r["exec"] = ex
        # --- memory
        r["memory"] = guest_memory(m)
        r["memory"]["qemu_rss_kib"] = m.qemu_rss_kib()
        r["memory"]["guest_ram_mib"] = 256
        r["memory"]["virtio_mem_pool_mib"] = 256
        log("run %d: guest MemTotal %d KiB, free %d, available %d; agent RSS %d KiB; QEMU RSS %s KiB (stand)"
            % (i, r["memory"]["memtotal_kib"], r["memory"]["memfree_kib"], r["memory"]["memavail_kib"],
               r["memory"]["agent_rss_kib"], r["memory"]["qemu_rss_kib"]))
        # --- identity: I 0xe
        ids = []
        for k in range(a.identity_n):
            t0 = time.monotonic()
            m.esc("I", "0xe")
            d = m.expect(DONE_RX, 120, "UNO_ID DONE after I 0xe")
            d = dict(code=int(d.group(1)), applied=int(d.group(2), 16), vmm_ms=int(d.group(3)), result=d.group(4).decode(),
                     wall_ms=round((time.monotonic() - t0) * 1000, 1))
            check(d["code"] == 0 and d["applied"] == 0xe, "I 0xe #%d: %s" % (k, d), problems)
            ids.append(d)
            log("run %d: I 0xe #%d -> code %d applied 0x%x, VMM %d ms, wall %.0f ms" % (i, k, d["code"], d["applied"], d["vmm_ms"], d["wall_ms"]))
        r["identity"] = dict(runs=ids, vmm_ms=stats([d["vmm_ms"] for d in ids]), wall_ms=stats([d["wall_ms"] for d in ids]))
        # --- reboots (optional): reset -> agent answers again
        rb = []
        for k in range(a.reboots):
            t0 = time.monotonic()
            m.send("reboot -f\n")
            m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+) ", 120, "machine reset")
            t_reset = time.monotonic() - t0
            m.expect(r"UNO_D1 EVENT power_on boot=(\d+)\r?\n", 30, "power on")
            t_pw = time.monotonic() - t0
            m.seen.pop("login_prompt", None)
            m.seen.pop("kernel_done", None)
            t_ag, tries = wait_agent(m, base + 20000 + 1000 * k, a.boot_timeout)
            t_ag = round(t_ag - (t0 - m.t0), 2)
            m.login(a.boot_timeout)
            rb.append(dict(reset_s=round(t_reset, 2), power_on_s=round(t_pw, 2), agent_ready_s=t_ag, probes=tries,
                           kernel_done_s=round(m.seen["kernel_done"] - (t0 - m.t0), 2) if "kernel_done" in m.seen else None,
                           login_prompt_s=round(m.seen["login_prompt"] - (t0 - m.t0), 2) if "login_prompt" in m.seen else None))
            log("run %d: reboot %d: reset %.1f s, power_on %.1f s, agent %.1f s" % (i, k, t_reset, t_pw, t_ag))
        if rb:
            r["reboot"] = dict(cycles=rb, agent_ready_s=stats([x["agent_ready_s"] for x in rb]))
    except Fail as e:
        problems.append(str(e))
        log("run %d FAIL: %s" % (i, e))
    finally:
        m.stop()
    r["vmm_console_tx_errors"] = m.console_tx_errors
    if m.console_tx_errors:
        log("run %d: VMM logged 'virtio console TX vq not ready' %d times (after a guest reboot; tolerated)" % (i, m.console_tx_errors))
    r["problems"] = problems
    r["pass"] = not problems
    res_runs.append(r)
    return not problems


def aggregate(runs):
    ok = [r for r in runs if r.get("boot")]
    agg = dict(runs=len(runs), passed=sum(1 for r in runs if r["pass"]))
    agg["boot_agent_ready_s"] = stats([r["boot"]["agent_ready_s"] for r in ok])
    agg["boot_login_prompt_s"] = stats([r["boot"].get("login_prompt_s") for r in ok])
    agg["boot_kernel_done_s"] = stats([r["boot"].get("kernel_done_s") for r in ok])
    agg["boot_vmm_ready_s"] = stats([r["boot"].get("vmm_ready_s") for r in ok])
    agg["boot_guest_start_s"] = stats([r["boot"].get("guest_start_s") for r in ok])
    for name in ("true", "uname", "out64k"):
        xs = [r for r in ok if "exec" in r and name in r["exec"]]
        agg["exec_%s_vmm_ms" % name] = stats([r["exec"][name]["vmm_ms"]["p50"] for r in xs])
        agg["exec_%s_wall_ms" % name] = stats([r["exec"][name]["wall_ms"]["p50"] for r in xs])
    xs = [r for r in ok if "identity" in r and r["identity"]["vmm_ms"]]
    agg["identity_0xe_vmm_ms"] = stats([d["vmm_ms"] for r in xs for d in r["identity"]["runs"]])
    agg["identity_0xe_wall_ms"] = stats([d["wall_ms"] for r in xs for d in r["identity"]["runs"]])
    xs = [r for r in ok if "memory" in r]
    agg["guest_memtotal_kib"] = stats([r["memory"]["memtotal_kib"] for r in xs])
    agg["guest_memavail_kib"] = stats([r["memory"]["memavail_kib"] for r in xs])
    agg["agent_rss_kib"] = stats([r["memory"]["agent_rss_kib"] for r in xs])
    agg["qemu_rss_kib"] = stats([r["memory"]["qemu_rss_kib"] for r in xs])
    xs = [r for r in ok if "reboot" in r]
    agg["reboot_agent_ready_s"] = stats([c["agent_ready_s"] for r in xs for c in r["reboot"]["cycles"]])
    agg["vmm_console_tx_errors"] = sum(r.get("vmm_console_tx_errors", 0) for r in runs)
    return agg


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--accel", default="tcg", help="QEMU accelerator (the D1 VMM needs SVM: kvm only on an AMD host)")
    ap.add_argument("--mem", default="2G", help="QEMU -m (the whole emulated node)")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--disk", required=True)
    ap.add_argument("--mkdisk", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", type=int, default=3, help="cold QEMU starts")
    ap.add_argument("--exec-n", type=int, default=10, help="repeats of each exec round-trip per run")
    ap.add_argument("--identity-n", type=int, default=2, help="I 0xe per run")
    ap.add_argument("--reboots", type=int, default=0, help="guest reboots per run (reset -> agent answers)")
    ap.add_argument("--boot-timeout", type=int, default=600)
    ap.add_argument("--label", default="emulator TCG on the dev machine", help="where the numbers come from (goes into a.json)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(a.disk):
        os.unlink(a.disk)
    subprocess.run([a.mkdisk, a.disk, "1", "512", "16777216", "GPT"], check=True, stdout=subprocess.DEVNULL)
    res = dict(label=a.label, accel=a.accel, cpu=a.cpu, qemu_mem=a.mem, host=os.uname().nodename,
               started=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), args=dict(runs=a.runs, exec_n=a.exec_n,
               identity_n=a.identity_n, reboots=a.reboots), runs=[])
    t0 = time.monotonic()
    ok = True
    for i in range(1, a.runs + 1):
        log("=== run %d/%d ===" % (i, a.runs))
        ok &= one_run(a, i, res["runs"])
        res["summary"] = aggregate(res["runs"])
        res["total_s"] = round(time.monotonic() - t0, 1)
        with open(os.path.join(a.out, "a.json"), "w") as f:
            json.dump(res, f, indent=1, ensure_ascii=False)
    s = res["summary"]
    print("[lif-a] %s: %d/%d runs ok (%s); agent ready %s s; exec true %s ms (VMM) / %s ms (wall); I 0xe %s ms; guest MemTotal %s KiB"
          % ("PASS" if ok else "FAIL", s["passed"], s["runs"], a.label, s["boot_agent_ready_s"], s["exec_true_vmm_ms"],
             s["exec_true_wall_ms"], s["identity_0xe_wall_ms"], s["guest_memtotal_kib"]))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
