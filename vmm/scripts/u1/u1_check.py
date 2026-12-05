#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm U1: clones with their own identity from memory snapshots (docs/CLONE_IDENTITY.md §7,
docs/U1_UNIFIED_VMM.md §4) on the U1 stand in QEMU TCG (-cpu EPYC,+svm,+npt). Emulator only, NOT hardware.

Every QEMU instance is as in scripts/s1/s1_run.py (store = 512 MiB host file on ivshmem, disk, user net) with
the U1 image (seL4 + the U1 VMM + the D1 guest kernel with the exec/identity agent in the initrd). One QEMU at a
time (the dev machine). The control page of the store tells a new instance what to do (boot, wake eagerly or
lazily) and, U1, which identity the clone gets (identity_mask, guest_mac at offset 64).

  A  golden: boot, login, identity (machine-id, SSH host key, MAC), exec over vsock, Ctrl-] h -> snapshot A
  B  §7 item 2: a new instance wakes A without identity = exact copy (same four, no UNO_ID line), exec works,
     poweroff -> UNO_D1 guest_shutdown code=1; then R e mac=... mask=0xf in place over the powered-off machine
  C  §7 item 3: a new instance wakes A eagerly with mask=0xf mac=NEW -> UNO_ID DONE code=0 applied=0xf, the four
     new, reboot -> the MAC stays new; Ctrl-] h -> snapshot C (the clone's)
  D  §7 item 3 lazily
  E  §7 item 4: mask=0x1 -> code=0 applied=0x1 at once, no agent session
  F  §7 item 5: the agent killed in the guest, snapshot, R mask=0xf -> code=1 applied=0x1 after the 15 s timeout
  H  §7 item 6: the pre-I1 agent (/root/uno-agent-old, no UXI1) in place of the real one, snapshot, R mask=0xf ->
     code=2 applied=0x1 at once (the connection closed without an exit frame, result=reset)
  G  §7 item 7: the second generation from C with a third MAC; and a copy of C carries C's MAC, not golden's
  --two-clones  §7 item 8: two instances from A with different MACs at once (needs 2 QEMUs; off by default)
Result: <out>/../u1.json (out/u1/u1.json with make u1-run) with the times (QEMU start -> resumed, resume ->
UNO_ID DONE, the VMM's restore numbers). stdlib only; run with python3 -I.
"""
import argparse
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "s1"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "d1"))
import s1_run  # noqa: E402
from s1_run import Fail, new_store, copy_file, write_ctl  # noqa: E402
from d1_run import check, kv, exec_cmd, exec_result, vsock_stats  # noqa: E402

ESC = b"\x1d"
FATAL = re.compile(rb"(Kernel panic|KERNEL PANIC|MON\|ERROR|seL4 root server abort|Unhandled fault|"
                   rb"VCPU will not be resumed|LDR\|ERROR|BUG: |Oops|general protection fault|Call Trace|"
                   rb"CLIENT_VMM\|ERROR(?! \(lapic_write_icr_low)|UNO_S1 [A-Z ]*FAILED|UNO_D1 [A-Z ]*FAILED|"
                   rb"rcu: INFO|soft lockup|hung_task|unhandled SVM exit|VMEXIT_INVALID)[^\n]*\n")
DONE_RX = (r"UNO_ID DONE code=(\d+) applied=0x([0-9a-f]+) ms=(\d+) result=(\S+) agent_kind=(-?\d+) "
           r"agent_code=(-?\d+) out_len=(\d+) err_len=(\d+)")
RESTORED_RX = (r"UNO_S1 restored: checks (\d+) us, RAM (\d+) us \((\d+) pages loaded now, (\d+) chunks verified\), "
               r"devices\+VCPU (\d+) us, total (\d+) us; TSC here vs guest (-?\d+) ppm; unmap before lazy (\d+) us")
RESUMED_RX = r"UNO_S1 RESUMED (\w+) ([\w-]+) seq=(\d+)[^\r\n]*\r?\n"
MACS = {"B": "02:00:0a:1e:00:62", "C": "02:00:0a:1e:00:63", "D": "02:00:0a:1e:00:64", "E": "02:00:0a:1e:00:65",
        "F": "02:00:0a:1e:00:66", "G": "02:00:0a:1e:00:67", "H": "02:00:0a:1e:00:6a", "X": "02:00:0a:1e:00:68",
        "Y": "02:00:0a:1e:00:69"}
IDENT_OFF = 64


def log(msg):
    print("[u1] %s" % msg, file=sys.stderr, flush=True)


def write_identity(store, mask, mac):
    """U1 control page fields after S1's 64 bytes: identity_mask, guest_mac (zero = exact copy)."""
    b = bytes(int(x, 16) for x in mac.split(":")) if mac else bytes(6)
    with open(store, "r+b") as f:
        f.seek(IDENT_OFF)
        f.write(struct.pack("<I6s6x", mask, b))


class Machine(s1_run.Machine):
    """s1_run's QEMU instance with the D1 line commands and U1's identity in the control page."""

    def __init__(self, a, name, store, disk, action, mask=0, mac=None):
        write_ctl(store, action)
        write_identity(store, mask, mac)
        self.mask, self.mac = mask, mac
        super().__init__(a, name, store, disk, action)

    def sh(self, cmd, timeout=120):
        """s1_run.sh with markers tolerant of a VMM log line glued to them: on a lazy clone the VMM's "first
        guest output/network packet" lines come late (ssh-keygen keeps the guest busy) and land on the marker's
        line (run 3: "@@B1@@CLIENT_VMM|INFO: UNO_S1 first guest network packet ...")."""
        self.n += 1
        n = self.n
        self.send("printf '@@B%%s@@\\n' %d; %s; printf '\\n@@E%%s@@ %%s\\n' %d $?\n" % (n, cmd, n))
        self.expect(r"@@B%d@@[^\n]*\n" % n, timeout, "start of command %d" % n)
        start = self.pos
        m = self.expect(r"@@E%d@@ (\d+)[^\n]*\n" % n, timeout, "end of command %d (%s)" % (n, cmd[:60]))
        body = bytes(self.out[start:self.pos - len(m.group(0))]).decode(errors="replace").replace("\r", "")
        body = s1_run.KMSG.sub(lambda k: "" if k.start() == 0 or body[k.start() - 1] == "\n" else k.group(1), body)
        return body.strip("\n"), int(m.group(1))

    def check_fatal(self):
        m = FATAL.search(bytes(self.out[max(0, self.fatal_checked - 200):]))
        self.fatal_checked = len(self.out)
        if m:
            raise Fail("%s: fatal marker %r" % (self.name, m.group(0).decode(errors="replace")))

    def esc(self, c, line=None):
        self.send(ESC + c.encode() + (line.encode() + b"\n" if line is not None else b""))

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


# ------------------------------------------------------------------------------------------------

def identity(m):
    out, _ = m.sh("echo MID=$(cat /etc/machine-id 2>/dev/null); "
                  "echo KEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | cut -d' ' -f2); "
                  "echo NKEYS=$(ls /etc/ssh/ssh_host_*_key 2>/dev/null | wc -l); "
                  "ifc=$(ls /sys/class/net | grep -v lo | head -1); echo IFC=$ifc; echo MAC=$(cat /sys/class/net/$ifc/address); "
                  "echo PERM=$(ethtool -P $ifc 2>/dev/null | awk '{print $NF}'); "
                  "echo TOOLS=$(command -v ssh-keygen >/dev/null && echo keygen)$(command -v ip >/dev/null && echo ,ip); "
                  "echo AGENT=$(pidof uno-agent); echo UP=$(cut -d' ' -f1 /proc/uptime)", 60)
    return dict(re.findall(r"^([A-Z]+)=(\S*)$", out, re.M))


def four(i):
    return (i.get("MID"), i.get("KEY"), i.get("MAC"))


def same_identity(x, y, keys):
    """The identity facts of x and y agree (keys: MID, KEY, MAC); KEY only if ssh-keygen is there."""
    for k in keys:
        if k == "KEY" and "keygen" not in x.get("TOOLS", ""):
            continue
        if x.get(k) != y.get(k):
            return False
    return True


def all_new(x, y, keys):
    for k in keys:
        if k == "KEY" and "keygen" not in x.get("TOOLS", ""):
            continue
        if not y.get(k) or x.get(k) == y.get(k):
            return False
    return True


def vmm_ready(m):
    r = m.expect(r"UNO_S1 VMM ready in (\d+) ms[^\n]*", 180, "VMM ready")
    m.t_ready = time.monotonic()  # host clock; the VMM's own ms count from its start, not from QEMU's
    return int(r.group(1))


def woke(m, st):
    """After the start of a restore: the VMM's numbers, RESUMED; times from QEMU start."""
    m.expect(r"UNO_S1 WAKE start", 60, "wake start")
    rs = m.expect(RESTORED_RX, 120, "restore numbers")
    m.expect(RESUMED_RX, 60, "resumed")
    st["t_resumed"] = time.monotonic()
    st["qemu_to_resumed_s"] = round(st["t_resumed"] - m.t0, 2)
    if getattr(m, "t_ready", None):  # QEMU start -> seL4 + VMM up (host clock), then -> RESUMED (LIF_DESIGN §4.2)
        st["qemu_to_vmm_ready_s"] = round(m.t_ready - m.t0, 2)
        st["vmm_ready_to_resumed_s"] = round(st["t_resumed"] - m.t_ready, 2)
    st.update(restore_total_us=int(rs.group(6)), restore_ram_us=int(rs.group(2)), pages_loaded_now=int(rs.group(3)),
              chunks_verified=int(rs.group(4)), devices_vcpu_us=int(rs.group(5)))
    hp = re.search(rb"hot-plug pages (\d+)", bytes(m.out[max(0, m.pos - 600):m.pos]))
    if hp:
        st["hotplug_pages_loaded"] = int(hp.group(1))
    log("%s: resumed %.2f s after QEMU start; restore %d us (RAM %d us, %d pages now) [emulator]" %
        (m.name, st["qemu_to_resumed_s"], st["restore_total_us"], st["restore_ram_us"], st["pages_loaded_now"]))


def done(m, st, timeout=90):
    r = m.expect(DONE_RX, timeout, "UNO_ID DONE")
    t = time.monotonic()
    d = dict(code=int(r.group(1)), applied=int(r.group(2), 16), ms=int(r.group(3)), result=r.group(4).decode(),
             agent_kind=int(r.group(5)), agent_code=int(r.group(6)),
             resumed_to_done_s=round(t - st["t_resumed"], 2) if "t_resumed" in st else None,
             qemu_to_done_s=round(t - m.t0, 2))
    st["done"] = d
    log("%s: UNO_ID DONE %s" % (m.name, d))
    return d


def hibernate(m, st):
    since = len(m.out)
    t0 = time.monotonic()
    m.esc("h")
    hm = m.expect(r"UNO_S1 HIBERNATED seq=(\d+) bytes=(\d+) pages=(\d+)", 180, "hibernate")
    sv = m.find_after(since, rb"UNO_S1 saved: state (\d+) us, pages (\d+) us \((\d+) of (\d+) stored, (\d+) KiB\), "
                             rb"total (\d+) us", 5)
    st.update(snap_seq=int(hm.group(1)), snap_bytes=int(hm.group(2)), snap_pages=int(hm.group(3)),
              save_us=int(sv.group(6)) if sv else None, save_wall_s=round(time.monotonic() - t0, 2))
    log("%s: hibernated seq %d, %d KiB, save %s us [emulator]" % (m.name, st["snap_seq"], st["snap_bytes"] // 1024,
                                                                   st["save_us"]))


def exec_echo(m, st, eid):
    exec_cmd(m, eid, 10000, "echo u1-%d" % eid)
    e = exec_result(m, eid, 120)
    st["exec"] = dict(result=e["result"], code=e["code"], ms=e["ms"], ok=e["result"] == "exit" and e["code"] == 0
                      and e["head"] == ("u1-%d\n" % eid).encode())
    if "t_resumed" in st:  # host clock: RESUMED -> the exec answered (docs/LIF_DESIGN.md §4.2 asked for it)
        st["exec"]["resumed_to_exec_s"] = round(time.monotonic() - st["t_resumed"], 2)
    return st["exec"]["ok"]


def settle(m):
    """A shell prompt that answers (the restored guest is at the prompt of the snapshot)."""
    m.sh("true", 60)


# ------------------------------------------------------------------------------------------------

def scenario(a, res, problems):
    steps = res["steps"]
    o = a.out
    keys = ("MID", "KEY", "MAC")
    snap_a, disk_a = os.path.join(o, "snap-A.bin"), os.path.join(o, "disk-A-snap.img")
    snap_c, disk_c = os.path.join(o, "snap-C.bin"), os.path.join(o, "disk-C-snap.img")

    def fresh(name, src_store=None, src_disk=None):
        store, disk = os.path.join(o, "store-%s.bin" % name), os.path.join(o, "disk-%s.img" % name)
        if src_store:
            copy_file(src_store, store)
            copy_file(src_disk, disk)
        else:
            new_store(store)
            a.mkdisk_fn(disk)
        return store, disk

    # ---- A: golden --------------------------------------------------------------------------
    st = steps["A"] = dict(what="golden: boot, identity, exec, snapshot")
    store, disk = fresh("A")
    m = Machine(a, "A-golden", store, disk, "boot")
    st["vmm_ready_ms"] = vmm_ready(m)
    t = time.monotonic()
    m.expect(r"login: ", a.boot_timeout, "login prompt")
    m.send("root\n")
    m.expect(r"# ", 60, "shell prompt")
    m.sh("dmesg -n 1", 60)
    st["boot_to_login_s"] = round(time.monotonic() - t, 1)
    # the agent is up before the snapshot (it starts from the init script; give it a moment)
    for _ in range(30):
        gold = identity(m)
        if gold.get("AGENT"):
            break
        time.sleep(1)
    st["identity"] = gold
    log("golden identity: %s" % gold)
    check(gold.get("AGENT", "") != "", "A: no uno-agent in the guest", problems)
    if not gold.get("MID"):
        res["note_mid"] = "the golden guest has no /etc/machine-id (initrd): the agent writes one with the first identity"
    if "keygen" not in gold.get("TOOLS", ""):
        res["note_keys"] = "no ssh-keygen in the guest: SSH host key checks skipped"
    check(exec_echo(m, st, 1), "A: exec over vsock before the snapshot: %s" % st.get("exec"), problems)
    hibernate(m, st)
    m.stop()
    copy_file(store, snap_a)
    copy_file(disk, disk_a)

    # ---- B: exact copy (§7 item 2), then R in place over the powered-off machine ----------------
    st = steps["B"] = dict(what="§7 item 2: copy without identity; exec; poweroff; R e mask=0xf in place")
    store, disk = fresh("B", snap_a, disk_a)
    m = Machine(a, "B-copy", store, disk, "eager")
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    # exec straight after RESUMED: resumed_to_exec_s is the A-restore path of docs/LIF_DESIGN.md §4.2 (snapshot -> answer)
    check(exec_echo(m, st, 2), "B: exec over vsock after the wake: %s" % st.get("exec"), problems)
    m.absent(r"UNO_ID", 5)
    settle(m)
    idb = identity(m)
    st["identity"] = idb
    check(same_identity(gold, idb, keys), "B: the copy's identity differs from golden: %s vs %s" % (four(gold), four(idb)),
          problems)
    st["vsock"] = vsock_stats(m)
    m.send("poweroff\n")
    m.expect(r"UNO_D1 EVENT guest_shutdown code=1 kind=poweroff", 120, "poweroff event")
    m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+)", 60, "machine reset after poweroff")
    m.absent(r"UNO_D1 EVENT power_on", 3)
    st["t_r"] = time.monotonic()
    m.esc("R", "e mac=%s mask=0xf" % MACS["B"])
    rs = m.expect(RESTORED_RX, 120, "restore numbers (R in place)")
    m.expect(RESUMED_RX, 60, "resumed (R in place)")
    st["t_resumed"] = time.monotonic()
    st["r_inplace"] = dict(restore_total_us=int(rs.group(6)), r_to_resumed_s=round(st["t_resumed"] - st["t_r"], 2))
    d = done(m, st)
    check(d["code"] == 0 and d["applied"] == 0xf, "B: R in place: expected code=0 applied=0xf, got %s" % d, problems)
    settle(m)
    idb2 = identity(m)
    st["identity_after_r"] = idb2
    check(all_new(gold, idb2, keys) and idb2.get("MAC") == MACS["B"],
          "B: after R in place the identity is not new: %s vs golden %s" % (four(idb2), four(gold)), problems)
    m.stop()

    # ---- C: eager clone with identity (§7 item 3), reboot keeps the MAC, snapshot of the clone ---
    st = steps["C"] = dict(what="§7 item 3 eager: wake with mask=0xf mac=%s; reboot; snapshot C" % MACS["C"])
    store, disk = fresh("C", snap_a, disk_a)
    m = Machine(a, "C-clone-eager", store, disk, "eager", 0xf, MACS["C"])
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    d = done(m, st)
    check(d["code"] == 0 and d["applied"] == 0xf, "C: expected code=0 applied=0xf, got %s" % d, problems)
    settle(m)
    idc = identity(m)
    st["identity"] = idc
    check(all_new(gold, idc, keys) and idc.get("MAC") == MACS["C"],
          "C: the clone's identity is not all new: %s vs golden %s" % (four(idc), four(gold)), problems)
    # ethtool -P (perm_addr) is fixed when the driver registers the device: the new config MAC shows there only
    # after the reboot (checked below); before it the live address is the agent's `ip link set`
    check(exec_echo(m, st, 3), "C: exec over vsock after the identity: %s" % st.get("exec"), problems)
    t = time.monotonic()
    m.send("reboot\n")
    m.expect(r"UNO_D1 EVENT guest_shutdown code=2 kind=reboot", 120, "reboot event")
    m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+)", 60, "machine reset")
    m.expect(r"UNO_D1 EVENT power_on", 10, "power on after reboot")
    m.expect(r"login: ", a.boot_timeout, "login prompt after reboot")
    m.send("root\n")
    m.expect(r"# ", 60, "shell prompt after reboot")
    m.sh("dmesg -n 1", 60)
    st["reboot_to_login_s"] = round(time.monotonic() - t, 1)
    idc2 = identity(m)
    st["identity_after_reboot"] = idc2
    check(idc2.get("MAC") == MACS["C"], "C: after reboot the MAC is %s, expected %s" % (idc2.get("MAC"), MACS["C"]),
          problems)
    if idc2.get("PERM"):
        check(idc2["PERM"] == MACS["C"], "C: after reboot ethtool -P shows %s, expected %s (virtio-net config "
              "did not survive the machine reset)" % (idc2["PERM"], MACS["C"]), problems)
    hibernate(m, st)
    m.stop()
    copy_file(store, snap_c)
    copy_file(disk, disk_c)

    # ---- D: lazy clone with identity (§7 item 3) ------------------------------------------------
    st = steps["D"] = dict(what="§7 item 3 lazy: wake lazily with mask=0xf mac=%s" % MACS["D"])
    store, disk = fresh("D", snap_a, disk_a)
    m = Machine(a, "D-clone-lazy", store, disk, "lazy", 0xf, MACS["D"])
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    d = done(m, st)
    check(d["code"] == 0 and d["applied"] == 0xf, "D: expected code=0 applied=0xf, got %s" % d, problems)
    settle(m)
    idd = identity(m)
    st["identity"] = idd
    check(all_new(gold, idd, keys) and idd.get("MAC") == MACS["D"],
          "D: the lazy clone's identity is not all new: %s vs golden %s" % (four(idd), four(gold)), problems)
    check(exec_echo(m, st, 4), "D: exec over vsock after the lazy wake: %s" % st.get("exec"), problems)
    m.stop()

    # ---- E: MAC only (§7 item 4) ---------------------------------------------------------------
    st = steps["E"] = dict(what="§7 item 4: mask=0x1 mac=%s: done by the VMM, no agent" % MACS["E"])
    store, disk = fresh("E", snap_a, disk_a)
    m = Machine(a, "E-mac-only", store, disk, "eager", 0x1, MACS["E"])
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    d = done(m, st, 30)
    check(d["code"] == 0 and d["applied"] == 0x1 and d["result"] == "vmm-only",
          "E: expected code=0 applied=0x1 result=vmm-only, got %s" % d, problems)
    settle(m)
    ide = identity(m)
    st["identity"] = ide
    st["vsock"] = vsock_stats(m)
    # the VMM's counters are this instance's (not in the snapshot): nothing opened = the agent was not asked
    check(st["vsock"].get("opened", 0) == 0, "E: a vsock connection was opened for mask=0x1: %s" % st["vsock"], problems)
    check(ide.get("MID") == gold.get("MID"), "E: machine-id changed with mask=0x1", problems)
    m.stop()

    # ---- F: no agent (§7 item 5) ----------------------------------------------------------------
    st = steps["F"] = dict(what="§7 item 5: agent killed before the snapshot; R e mask=0xf -> code=1 applied=0x1")
    store, disk = fresh("F", snap_a, disk_a)
    m = Machine(a, "F-no-agent", store, disk, "eager")
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    settle(m)
    out, _ = m.sh("kill $(pidof uno-agent) 2>/dev/null; sleep 1; pidof uno-agent >/dev/null && echo ALIVE || echo GONE", 60)
    check("GONE" in out, "F: the agent did not die: %r" % out, problems)
    hibernate(m, st)
    st["t_r"] = time.monotonic()
    m.esc("R", "e mac=%s mask=0xf" % MACS["F"])
    m.expect(RESUMED_RX, 120, "resumed (R without agent)")
    st["t_resumed"] = time.monotonic()
    d = done(m, st, 60)
    check(d["code"] == 1 and d["applied"] == 0x1, "F: expected code=1 applied=0x1, got %s" % d, problems)
    m.stop()

    # ---- H: the old agent (§7 item 6) -----------------------------------------------------------
    st = steps["H"] = dict(what="§7 item 6: the pre-I1 agent (no UXI1) instead of the real one; R e mask=0xf -> code=2 applied=0x1")
    store, disk = fresh("H", snap_a, disk_a)
    m = Machine(a, "H-old-agent", store, disk, "eager")
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    settle(m)
    out, _ = m.sh("kill $(pidof uno-agent) 2>/dev/null; sleep 1; pidof uno-agent >/dev/null && echo ALIVE; "
                  "/root/uno-agent-old </dev/null >/dev/null 2>/tmp/uno-agent-old.log & sleep 1; "
                  "pidof uno-agent-old >/dev/null && echo OLD_UP || echo OLD_DOWN", 60)
    check("ALIVE" not in out and "OLD_UP" in out, "H: could not swap the agent for the old one: %r" % out, problems)
    hibernate(m, st)
    st["t_r"] = time.monotonic()
    m.esc("R", "e mac=%s mask=0xf" % MACS["H"])
    m.expect(RESUMED_RX, 120, "resumed (R with the old agent)")
    st["t_resumed"] = time.monotonic()
    d = done(m, st, 60)
    check(d["code"] == 2 and d["applied"] == 0x1 and d["result"] == "reset" and d["agent_kind"] == -1,
          "H: expected code=2 applied=0x1 result=reset agent_kind=-1, got %s" % d, problems)
    settle(m)
    idh = identity(m)
    st["identity"] = idh
    # the old agent touched nothing in the guest: the live four are golden's (the VMM's new MAC sits in the
    # virtio-net config and reaches the guest only when the driver re-reads it: after the reboot below)
    check(same_identity(gold, idh, keys), "H: the old agent changed something: %s vs golden %s" % (four(idh), four(gold)),
          problems)
    t = time.monotonic()
    m.send("reboot\n")
    m.expect(r"UNO_D1 EVENT guest_shutdown code=2 kind=reboot", 120, "reboot event")
    m.expect(r"UNO_D1 EVENT machine_reset ms=(\d+)", 60, "machine reset")
    m.expect(r"UNO_D1 EVENT power_on", 10, "power on after reboot")
    m.expect(r"login: ", a.boot_timeout, "login prompt after reboot")
    m.send("root\n")
    m.expect(r"# ", 60, "shell prompt after reboot")
    m.sh("dmesg -n 1", 60)
    st["reboot_to_login_s"] = round(time.monotonic() - t, 1)
    idh2 = identity(m)
    st["identity_after_reboot"] = idh2
    check(idh2.get("MAC") == MACS["H"] and idh2.get("MID") == gold.get("MID"),
          "H: after reboot expected MAC %s (the VMM's bit) with golden machine-id, got %s" % (MACS["H"], four(idh2)), problems)
    m.stop()

    # ---- G: second generation (§7 item 7) -------------------------------------------------------
    st = steps["G"] = dict(what="§7 item 7: from the clone's snapshot C with mask=0xf mac=%s" % MACS["G"])
    store, disk = fresh("G", snap_c, disk_c)
    m = Machine(a, "G-gen2", store, disk, "eager", 0xf, MACS["G"])
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    d = done(m, st)
    check(d["code"] == 0 and d["applied"] == 0xf, "G: expected code=0 applied=0xf, got %s" % d, problems)
    settle(m)
    idg = identity(m)
    st["identity"] = idg
    check(all_new(idc2, idg, keys) and idg.get("MAC") == MACS["G"],
          "G: the second generation's identity is not all new: %s vs C %s" % (four(idg), four(idc2)), problems)
    m.stop()
    st = steps["G-copy"] = dict(what="§7 item 7: a copy of C carries C's MAC %s, not golden's" % MACS["C"])
    store, disk = fresh("Gc", snap_c, disk_c)
    m = Machine(a, "G-copy-of-C", store, disk, "eager")
    st["vmm_ready_ms"] = vmm_ready(m)
    woke(m, st)
    m.absent(r"UNO_ID", 5)
    settle(m)
    idgc = identity(m)
    st["identity"] = idgc
    check(same_identity(idc2, idgc, keys) and idgc.get("MAC") == MACS["C"],
          "G-copy: not C's identity: %s vs C %s" % (four(idgc), four(idc2)), problems)
    m.stop()

    # ---- two clones at once (§7 item 8), optional -------------------------------------------------
    if a.two_clones:
        st = steps["X"] = dict(what="§7 item 8: two clones of A at once, MACs %s and %s" % (MACS["X"], MACS["Y"]))
        sx, dx = fresh("X", snap_a, disk_a)
        sy, dy = fresh("Y", snap_a, disk_a)
        mx = Machine(a, "X-clone", sx, dx, "eager", 0xf, MACS["X"])
        my = Machine(a, "Y-clone", sy, dy, "eager", 0xf, MACS["Y"])
        stx, sty = {}, {}
        for mm, s in ((mx, stx), (my, sty)):
            vmm_ready(mm)
            woke(mm, s)
        for mm, s, mac in ((mx, stx, MACS["X"]), (my, sty, MACS["Y"])):
            d = done(mm, s)
            check(d["code"] == 0 and d["applied"] == 0xf, "%s: %s" % (mm.name, d), problems)
            settle(mm)
            i = identity(mm)
            s["identity"] = i
            check(i.get("MAC") == mac, "%s: MAC %s, expected %s" % (mm.name, i.get("MAC"), mac), problems)
        st["X"], st["Y"] = stx, sty
        mx.stop()
        my.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--accel", default="tcg", help="tcg (SVM emulated) or kvm (nested SVM on an AMD host)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--mkdisk", required=True, help="sDDF mkvirtdisk")
    ap.add_argument("--timeout", type=float, default=5400)
    ap.add_argument("--boot-timeout", type=int, default=900)
    ap.add_argument("--two-clones", action="store_true", help="§7 item 8: two clones at once (2 QEMUs)")
    a = ap.parse_args()
    a.smp_args = []
    a.prof = {}
    os.makedirs(a.out, exist_ok=True)
    a.mkdisk_fn = lambda path: subprocess.run([a.mkdisk, path, "1", "512", "16777216", "GPT"], check=True,
                                              stdout=subprocess.DEVNULL)
    res = dict(started=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), steps={},
               note="QEMU %s emulation on the dev machine (-cpu %s, nested SVM), NOT hardware" % (a.accel.split(",")[0].upper(), a.cpu))
    problems = []
    t0 = time.monotonic()
    signal.signal(signal.SIGALRM, lambda *x: (_ for _ in ()).throw(Fail("global timeout %d s" % a.timeout)))
    signal.alarm(int(a.timeout))
    try:
        scenario(a, res, problems)
    except Fail as e:
        problems.append(str(e))
        log("FAIL: %s" % e)
        for m in list(s1_run.LIVE):
            m.stop(linger=3)
    finally:
        signal.alarm(0)
        for p in subprocess.run(["pgrep", "-f", "s1store.*%s" % a.out], capture_output=True, text=True).stdout.split():
            try:
                os.kill(int(p), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
    for st in res["steps"].values():
        for k in ("t_resumed", "t_r"):
            st.pop(k, None)
    res["problems"] = problems
    res["pass"] = not problems
    res["wall_s"] = round(time.monotonic() - t0)
    closed = {"1": "A" in res["steps"] and "snap_seq" in res["steps"]["A"],
              "2": "B" in res["steps"] and "vsock" in res["steps"]["B"],
              "3": "C" in res["steps"] and "snap_seq" in res["steps"]["C"] and "identity" in res["steps"].get("D", {}),
              "4": "E" in res["steps"] and "identity" in res["steps"]["E"],
              "5": "F" in res["steps"] and "done" in res["steps"]["F"],
              "6": "H" in res["steps"] and "identity_after_reboot" in res["steps"]["H"],
              "7": "G-copy" in res["steps"] and "identity" in res["steps"]["G-copy"],
              "8": "X" in res["steps"]}
    res["s7_items_run"] = [k for k, v in closed.items() if v]
    path = os.path.join(os.path.dirname(os.path.abspath(a.out)), "u1.json")
    with open(path, "w") as f:
        json.dump(res, f, indent=1, default=str)
    log("%s%s (%s, %d s)" % ("PASS" if not problems else "FAIL", "" if not problems else ": " + "; ".join(problems), path,
                             res["wall_s"]))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
