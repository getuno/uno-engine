#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""docs/AB_STAND.md: the gate scenario «install → update → bad update → rollback by itself» in QEMU.

With --efi (the gate): QEMU boots through OVMF and our EFI loader; boot 0 installs from the stick (--stick) onto the
blank disk, every later boot the loader on the machine decides the slot (boot/efi/src/disk.rs) and its line opens
the boot. Without --efi: the disk already carries the installation and the host plays the loader with
`uno-abtool decide` (the record written, the slot's image verified and extracted), starting QEMU with that kernel
and system. Either way -no-reboot: the manager's reset ends QEMU; the lines are checked in order; before a boot the
host may play the gateway: `uno-abtool offer` puts an update image into the mailbox on uno-data.

Boots (the expected story, docs/AB_STAND.md §3):
  1  A v1 pending → healthy → v2 offered → staged into B → reset
  2  B v2 pending → healthy → v3 (the no-link image) offered → staged into A → reset
  3–5  A v3 pending, 2/1/0 tries left → no gateway link → reset
  6  A is bad, B v2 good boots → healthy again → idle (the host stops QEMU)
Result: out/result.json, exit 0 on PASS. stdlib only; run with python3 -I.
"""
import argparse
import shutil
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time

FATAL = re.compile(rb"MGR\|FAIL|MGR\|PANIC|MGR\|TEST [^\n]*: FAIL|Out of untypeds")


def abtool(a, *args, check=True):
    r = subprocess.run([a.abtool, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("uno-abtool %s: exit %d\n%s" % (" ".join(args), r.returncode, r.stdout))
    return r


def send_keys(path, keys):
    """QEMU key names pressed one by one over QMP send-key (4 per second). "ok" or the error."""
    sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sk.settimeout(10)
    try:
        sk.connect(path)
        f = sk.makefile("rwb", buffering=0)

        def call(c):
            f.write(json.dumps(c).encode() + b"\n")
            while True:
                r = json.loads(f.readline())
                if "return" in r or "error" in r:
                    return r
        json.loads(f.readline())  # greeting
        call({"execute": "qmp_capabilities"})
        for k in keys.split():
            r = call({"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": k}], "hold-time": 60}})
            if "error" in r:
                return json.dumps(r["error"])
            time.sleep(0.25)
        return "ok"
    except OSError as e:
        return str(e)
    finally:
        sk.close()


def boot(a, n, expect, end, log):
    """One boot: decide (the loader), QEMU until the reset or the idle line, the lines in order.
    Returns (ok, reason, seconds)."""
    out_dir = os.path.join(a.out, "boot%d" % n)
    os.makedirs(out_dir, exist_ok=True)
    cmd = [a.qemu, "-machine", a.machine, "-accel", a.accel, "-cpu", a.cpu, "-m", "size=" + a.mem, "-no-reboot",
           "-drive", "file=%s,if=none,format=raw,id=nvme0" % a.disk,
           "-device", "nvme,drive=nvme0,serial=UNO-NVME-0001,addr=0x%x.0" % a.nvme_dev]
    if a.efi:
        # the real chain: OVMF, our EFI loader from the disk's ESP (or the installer's stick), GOP for its screen
        # no 64-bit PCI window: the NVMe's BAR0 must be below 4 GiB, where the manager's driver has it baked in
        # --console com2: the laptop variants' seL4 console is COM2 (variant.conf console_port=0x2f8) while the
        # loader always writes COM1 (boot/efi/src/screen.rs): one multiplexed stdio chardev carries both
        serial = (["-chardev", "stdio,id=ser,mux=on,signal=off", "-serial", "chardev:ser", "-serial", "chardev:ser"]
                  if a.console == "com2" else ["-serial", "mon:stdio"])
        cmd += ["-display", "none", "-vga", "std"] + serial + ["-fw_cfg", "name=opt/ovmf/X-PciMmio64Mb,string=0",
                "-drive", "if=pflash,format=raw,readonly=on,file=" + a.efi,
                "-drive", "if=pflash,format=raw,file=" + a.vars_copy]
        if expect.get("stick"):
            cmd += ["-drive", "file=%s,format=raw,if=ide" % a.stick]
            if a.kbd:
                # the installer asks (docs/INSTALLER_KEYBOARD.md): a USB keyboard, its keys over QMP
                qmp_path = os.path.join(out_dir, "qmp.sock")
                if os.path.exists(qmp_path):
                    os.unlink(qmp_path)
                cmd += ["-device", "qemu-xhci,id=kbdxhci", "-device", "usb-kbd,bus=kbdxhci.0",
                        "-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    else:
        r = abtool(a, "decide", a.disk, "--keys", a.keys, "--target", a.target, "--out", out_dir, check=False)
        log.write(("== boot %d: decide (exit %d)\n%s" % (n, r.returncode, r.stdout)).encode())
        if r.returncode != 0:
            return False, "decide failed (exit %d): %s" % (r.returncode, r.stdout.strip().splitlines()[-1:]), 0
        m = re.search(r"uno\.slot=([AB]) uno\.version=(\d+)", r.stdout)
        if not m or (m.group(1), int(m.group(2))) != expect["slot"]:
            return False, "decided %s, expected slot %s v%d" % (m.group(0) if m else "nothing", *expect["slot"]), 0
        cmd += ["-nographic", "-serial", "mon:stdio", "-vga", "none",
                "-kernel", os.path.join(out_dir, "kernel.elf"), "-initrd", os.path.join(out_dir, "system.img")]
    log.write(("== boot %d: %s\n" % (n, " ".join(cmd))).encode())
    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
                         start_new_session=True)
    out = bytearray()
    pos = 0
    ok, reason = True, ""
    exited = False
    try:
        lines = list(expect["lines"])
        deadline = t0 + a.boot_timeout
        while True:
            if lines and isinstance(lines[0], dict):
                keys = lines.pop(0)["keys"]
                r = send_keys(os.path.join(out_dir, "qmp.sock"), keys)
                print("[ab] boot %d %7.2f s  keys %s: %s" % (n, time.monotonic() - t0, keys, r), file=sys.stderr, flush=True)
                log.write(("\n== boot %d: keys %s: %s\n" % (n, keys, r)).encode())
                if r != "ok":
                    ok, reason = False, "send-key: %s" % r
                    break
                continue
            if lines:
                m = re.compile(lines[0].encode()).search(bytes(out[pos:]))
                if m:
                    print("[ab] boot %d %7.2f s  %s" % (n, time.monotonic() - t0, lines[0]), file=sys.stderr, flush=True)
                    pos += m.end()
                    lines.pop(0)
                    continue
            fm = FATAL.search(bytes(out))
            if fm:
                ok, reason = False, "fatal marker: %r" % fm.group(0).decode(errors="replace")
                break
            if not lines and end == "idle":
                ok, reason = True, "idle: QEMU stopped by the host"
                break
            if exited:
                ok = not lines
                reason = "QEMU exited (reset)" if ok else "QEMU exited before %r" % lines[0]
                break
            if time.monotonic() > deadline:
                ok, reason = False, "timeout waiting for %r" % (lines[0] if lines else "the exit")
                break
            rd, _, _ = select.select([p.stdout], [], [], 0.05)
            if rd:
                chunk = os.read(p.stdout.fileno(), 65536)
                if chunk:
                    out.extend(chunk)
                    log.write(chunk)
                    log.flush()
                else:
                    exited = True
            if p.poll() is not None and not rd:
                exited = True
        if ok and end == "reset" and not exited:
            ok, reason = False, "the manager did not reset"
    finally:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        log.write(b"\n== boot %d: %s (%s)\n" % (n, b"PASS" if ok else b"FAIL", reason.encode()))
    return ok, reason, round(time.monotonic() - t0, 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--abtool", required=True)
    ap.add_argument("--keys", required=True)
    ap.add_argument("--target", default="x86_64-uefi-laptop")
    ap.add_argument("--update", action="append", default=[], help="N=IMAGE: the signed image of version N")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--machine", default="pc")
    ap.add_argument("--accel", default="kvm")
    ap.add_argument("--cpu", default="host,+vmx")
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--nvme-dev", type=int, default=4)
    ap.add_argument("--stable-s", type=int, default=5)
    ap.add_argument("--link-s", type=int, default=20)
    ap.add_argument("--efi", help="OVMF code image: boot through the firmware and our EFI loader, not -kernel")
    ap.add_argument("--vars", help="OVMF variables image (copied into --out)")
    ap.add_argument("--stick", help="the installer's stick image (scripts/m1/mkstick.sh): boot 0 installs from it")
    ap.add_argument("--console", choices=("com1", "com2"), default="com1",
                    help="--efi: where the images' kernel command line puts the seL4 console (the stand's conf: COM1; "
                         "the laptop variants, hw/mkvariant.sh: COM2 — then COM1 and COM2 are both read, the loader's lines are on COM1)")
    ap.add_argument("--kbd", action="store_true",
                    help="the installer asks on a USB keyboard (v-inst 1536): boot 0 gets one and types STERET + Enter")
    ap.add_argument("--images", default="", help="a word on the images for result.json's note (e.g. the hardware variants)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.efi:
        if not (a.vars and a.stick):
            sys.exit("--efi needs --vars and --stick")
        a.vars_copy = os.path.join(a.out, "OVMF_VARS.fd")
        os.makedirs(a.out, exist_ok=True)
        shutil.copy(a.vars, a.vars_copy)
    a.boot_timeout = 180 + a.stable_s + a.link_s
    os.makedirs(a.out, exist_ok=True)
    updates = dict((int(k), v) for k, v in (u.split("=", 1) for u in a.update))
    if set(updates) != {2, 3}:
        sys.exit("--update 2=… --update 3=… (v2: the good image, v3: the no-link image)")

    def booted(slot, ver, state, tries, boots):
        return r"MGR\|AB: booted slot %s v%d \(%s, %d tries left, boot %d\)" % (slot, ver, state, tries, boots)

    healthy = r"MGR\|AB: slot %s healthy: good v%d, highest_ok %d"
    nolink = r"MGR\|AB: no gateway link in %d s: not healthy, reset \(0x[0-9A-F]+\)" % a.link_s
    def loader(slot, ver, state, tries, boots):
        # the EFI loader's line (boot/efi/src/disk.rs): the same words as uno-abtool's, the record it wrote
        return r"UNO: booting slot %s v%d \(%s, %d tries left, boot %d\)" % (slot, ver, state, tries, boots)

    story = [
        {"offer": 2, "b": ("A", 1, "pending", 2, 1), "end": "reset", "lines": [
            r"MGR\|RESULT nvme: PASS", healthy % ("A", 1, 1),
            r"MGR\|AB: update offered", r"MGR\|AB: staging v2 into slot B",
            r"MGR\|AB: update v2 staged in slot B: pending, 3 tries, preferred"]},
        {"offer": 3, "b": ("B", 2, "pending", 2, 1), "end": "reset", "lines": [
            healthy % ("B", 2, 2),
            r"MGR\|AB: staging v3 into slot A", r"MGR\|AB: update v3 staged in slot A: pending, 3 tries, preferred"]},
        {"b": ("A", 3, "pending", 2, 2), "end": "reset", "lines": [nolink]},
        {"b": ("A", 3, "pending", 1, 3), "end": "reset", "lines": [nolink]},
        {"b": ("A", 3, "pending", 0, 4), "end": "reset", "lines": [nolink]},
        {"b": ("B", 2, "good", 2, 2), "end": "idle", "lines": [
            healthy % ("B", 2, 2), r"MGR\|AB: idle: no update offered"]},
    ]
    for st in story:
        b = st["b"]
        st["slot"] = (b[0], b[1])
        tail = r"; other slot A v3 \(bad\)" if b == ("B", 2, "good", 2, 2) else ""
        st["lines"].insert(1 if st["lines"][0].startswith(r"MGR\|RESULT") else 0, booted(*b) + tail)
        if a.efi:
            st["lines"].insert(0, loader(*b))
    if a.efi:
        # boot 0: the installer's stick (our loader, the installer image) writes the blank disk
        story = [{"stick": True, "slot": ("-", 0), "end": "idle", "lines": [
            r"UNO loader [0-9.]+: start", r"pci: NVMe [0-9a-f:.]+ [0-9a-f:]+ BAR0 0x[0-9a-f]+ line [0-9]+",
            r"image \\uno\\uno\.img: ", r"MGR\|RESULT nvme: PASS"]
            + ([r"MGR\|INSTALL: keyboard: 1 attached", {"keys": "s t e r e t ret"},
                r"MGR\|INSTALL: СТЕРЕТЬ confirmed from the keyboard"] if a.kbd else [])
            + [r"MGR\|RESULT install: PASS"]}] + story
    results = []
    ok = True
    with open(os.path.join(a.out, "scenario.log"), "wb") as log:
        for n, st in enumerate(story, 0 if a.efi else 1):
            if "offer" in st:
                r = abtool(a, "offer", a.disk, updates[st["offer"]])
                log.write(("== boot %d: offer v%d: %s" % (n, st["offer"], r.stdout)).encode())
            good, reason, secs = boot(a, n, st, st["end"], log)
            results.append({"boot": n, "slot": "%s v%d" % st["slot"], "ok": good, "reason": reason, "s": secs})
            print("[ab] boot %d: %s  %s (%.1f s)" % (n, "PASS" if good else "FAIL", reason, secs), file=sys.stderr, flush=True)
            if not good:
                ok = False
                break
        state = abtool(a, "state", a.disk, check=False).stdout
        log.write(("== final state\n%s" % state).encode())
    if ok:
        want = ("slot A: v3 bad tries_left 0", "slot B: v2 good tries_left 3", "highest_ok 2")
        missing = [w for w in want if w not in state]
        if missing:
            ok = False
            results.append({"final": False, "reason": "final state lacks %r" % missing})
    res = {"ok": ok, "boots": results, "final_state": state,
           "note": "QEMU %s on %s (NOT hardware); %s" % (a.accel.upper(), os.uname().nodename,
                    "OVMF + our EFI loader from the disk, the installer from a stick" if a.efi else "the loader is played by uno-abtool on the host")
           + ("; " + a.images if a.images else "")}
    with open(os.path.join(a.out, "result.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("AB SCENARIO: %s (%d boots)" % ("PASS" if ok else "FAIL", len([r for r in results if "boot" in r])), file=sys.stderr)
    print(state, file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
