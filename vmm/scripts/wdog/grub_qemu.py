#!/usr/bin/env python3
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The demo node's boot fallback in QEMU (docs/DEMO_NODE_BOOT.md §5): Ubuntu's own signed shim + GRUB, the generator
hw/demo-node/45_uno_demo, and the wdog stand image (built with a short alive timeout) on a disk shaped like the
server's: GPT, partition 1 the ESP (EFI/BOOT and EFI/ubuntu: shimx64.efi.signed, grubx64.efi.signed, a grub.cfg that
finds /boot by label), partition 2 an ext4 /boot with grub/grub.cfg, grub/grubenv, grub/x86_64-efi/*.mod and
uno-demo/. QEMU q35 + OVMF (no Secure Boot, as the demo server) under KVM, rebooting freely; the run reads GRUB's and seL4's
lines on the serial port and QMP events, and checks the sequence of boots:

  fail      stub b10: each seL4 boot goes silent -> TCO reset; boots 1, 2, 3 are seL4, the 4th is Ubuntu
  healthy   stub h10: MARK_HEALTHY, then silent -> reset; GRUB sees a5 each time: seL4 four times, tries stay 1
  maint     stub m15: RESET_NOW + maintenance -> the next boot is Ubuntu (5a), tries 0
  hang      loader.img is garbage: seL4 never reaches the PD wdog; only the TCO GRUB armed can reset;
            3 such boots, then Ubuntu
  badimage  sel4_32.elf is not a multiboot2 kernel: GRUB armed the TCO, multiboot2 fails -> GRUB stops the timer and
            boots Ubuntu; Ubuntu (it does not feed the TCO) stays up past the GRUB timeout: no reset
  mismatch  boot.conf says another PMBASE: GRUB does not arm, so it never boots seL4 -> Ubuntu at once
  off       grubenv uno_mode=ubuntu: Ubuntu, no seL4
  spark-maint  Spark's emulator image with the PD wdog (demo-img.sh WDOG=0x660 WDOG_TEST=1; --spark-dir): visitors
            (TLS handshakes on 127.0.0.1:--port) until the manager says healthy, then POST /admin/maintenance with the
            emulator's token -> the manager writes 5a, wdog resets -> GRUB: cmos [5a], Ubuntu once, counter 0 ->
            the Ubuntu stand-in does what uno-demo-node.sh deploy does to the boot (uno_tries=0, CMOS 00) and reboots
            -> seL4 again, healthy again (cutover review 4.12, P0-2)
  spark-maint-early  as spark-maint, but nobody visits the first boot: its first and only TLS handshake is POST
            /admin/maintenance, 12 s after the first alive (alives >= 3 on that tick), before the manager is healthy. The manager must not call itself healthy on that
            handshake and write a5 over 5a: boot 2 must be Ubuntu (cmos 5a), with no healthy line in boot 1 (a review's
            review of the cutover fixes, 4.12 13:28, P0)
  secureboot  OVMF with Secure Boot on and Microsoft's keys (the demo server has it off): shim verifies GRUB, GRUB's lockdown
            refuses iorw/memrw, so GRUB cannot arm the TCO -> Ubuntu, seL4 never starts (a known limit, not a failure)

PASS/FAIL on the last line; exit 0 only for PASS.
"""
import argparse
import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHIM = "/usr/lib/shim/shimx64.efi.signed"
GRUB_SIGNED = "/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed"
GRUB_MODS = "/usr/lib/grub/x86_64-efi"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
OVMF_CODE_SB = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS_SB = "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"

with open(os.path.join(ROOT, "hw", "demo-node", "cmos-index")) as _f:
    CMOS_INDEX = _f.read().strip()
DECIDE = re.compile(r"uno-demo: cmos \[([0-9a-f]*)\] tries (\d*) \(read back \[(\d*)\]\) maintenance (\d) -> (sel4|ubuntu)")
OFF = re.compile(r"uno-demo: uno_mode \[(.*)\] is not sel4 -> ubuntu")
GRUB_ARMED = "uno-demo: watchdog armed by GRUB"
NOT_ARMED = "uno-demo: watchdog NOT armed"
NOT_LOADED = "uno-demo: seL4 image did not load"
TCO_S = 30
ALIVE_S = 12  # the stand of make wdog-grub-test (WDOG_ALIVE_S=12)
NIB_PAT = {"gcs": "^(.*)(.)(.)$", "smi": "^(.*)(.)(...)$"}
NIBBLE = [  # value as GRUB prints it, which bit, expected value after clearing, changed
    ("20", "gcs", "00", 1), ("61", "gcs", "41", 1), ("0", "gcs", "0", 0), ("1f", "gcs", "1f", 0), ("3e", "gcs", "1e", 1),
    ("a5", "gcs", "85", 1), ("ffffffff", "gcs", "ffffffdf", 1), ("fed1c021", "gcs", "fed1c001", 1),
    ("2033", "smi", "0033", 1), ("33", "smi", "33", 0), ("ffff", "smi", "dfff", 1), ("1000", "smi", "1000", 0),
    ("12347678", "smi", "12345678", 1), ("12345678", "smi", "12345678", 0), ("e003", "smi", "c003", 1)]
NIB_RE = re.compile(r"NIB (\S+) (gcs|smi) -> \[(\S*)\] (\d)")
TCO_ARMED = re.compile(r"uno-tco: watchdog armed by GRUB: reset (\d+) ms from now; SMI (.*?); GCS (\S+) -> (\S+); (.*)")
TCO_FIRST = "uno-tco: SMI locked on: on the demo server the reset comes at the first expiry"
TCO_NOT = "uno-tco: watchdog NOT armed"
TCO_UBUNTU_TEST = "UNO-TEST: ubuntu test running, not feeding"
TCO_TARGET_BOOT = "UNO-TARGET: booting seL4 one time"
UBUNTU = "UNO-TEST: ubuntu entry"
SB_ON = re.compile(r"UNO-TEST: secure boot lockdown \[y\]")
WDOG_ARMED = "wdog: armed TCO v2"
SPARK_HEALTHY = "cellmgr: watchdog: healthy"
SPARK_ALIVE = "cellmgr: watchdog: first alive"
SPARK_MAINT = "cellmgr: maintenance: GRUB's CMOS marker = maintenance"
DEPLOY_STANDIN = "UNO-TEST: deploy stand-in"

CASES = {
    "fail": dict(scn="b10"),
    # the demo server's firmware (TCO_LOCK, SMI_EN.TCO_EN on, a reset at the first expiry; OVMF does the same): the PD must
    # count its alive timeout to the first expiry, so the reset still comes alive_timeout after the last alive
    "locked-fail": dict(scn="b10", locked=True),
    "healthy": dict(scn="h10"),
    "maint": dict(scn="m15"),
    "hang": dict(scn="a", garbage=True, grub_s=30),
    "mismatch": dict(scn="a", pmbase="1801"),
    "badimage": dict(scn="a", badkernel=True, grub_s=30, ubuntu_sleep=45),
    "off": dict(scn="a", mode="ubuntu"),
    "secureboot": dict(scn="a", sb=True),
    "spark-maint": dict(scn="a", spark=True, deploy=True, timeout=1500),
    "spark-maint-early": dict(scn="a", spark=True, deploy=True, early=True, timeout=1500),
    # the 4.12 window (44_uno_tco): GRUB arms, a one-time seL4 entry runs, nothing feeds, reset -> Ubuntu
    "tco-chain": dict(scn="a", tco=True, garbage=True, next="uno-tco-arm", then="uno-vmm-target"),
    "tco-test": dict(scn="a", tco=True, next="uno-tco-ubuntu-test"),
    # as the demo server (4.12): the firmware has set TCO_LOCK with SMI_EN.TCO_EN on; GRUB must say so and still arm. QEMU's
    # OVMF may or may not reset at the first expiry's SMI: a reset at either expiry passes
    "tco-locked": dict(scn="a", tco=True, next="uno-tco-ubuntu-test", locked=True),
    # GRUB's read-modify-write of NO_REBOOT and TCO_EN on sample values (QEMU's GCS reads 0, so the write is not
    # exercised by the other cases): uno_tco_clr from 44_uno_tco, in the signed GRUB itself
    "tco-nibble": dict(scn="a", tco=True, nibble=True, next=""),
    "tco-mismatch": dict(scn="a", tco=True, garbage=True, pmbase="1801", next="uno-tco-arm", then="uno-vmm-target",
                         ubuntu_sleep=45),
}


def run(cmd, **kw):
    subprocess.run(cmd, check=True, **kw)


def build_disk(a, case, work):
    c = CASES[case]
    bootfs = os.path.join(work, "bootfs")
    shutil.rmtree(bootfs, ignore_errors=True)
    demo = os.path.join(bootfs, "uno-demo")
    grubd = os.path.join(bootfs, "grub")
    os.makedirs(demo)
    os.makedirs(os.path.join(grubd, "x86_64-efi"))
    if c.get("badkernel"):
        with open(os.path.join(demo, "sel4_32.elf"), "wb") as f:
            f.write(b"\x7fELF" + b"\0" * 8188)
    else:
        shutil.copy(a.kernel, os.path.join(demo, "sel4_32.elf"))
    if c.get("garbage"):
        with open(os.path.join(demo, "loader.img"), "wb") as f:
            f.write(b"\0" * 4096)
    else:
        shutil.copy(a.img, os.path.join(demo, "loader.img"))
    for f in os.listdir(GRUB_MODS):
        if f.endswith((".mod", ".lst")):
            shutil.copy(os.path.join(GRUB_MODS, f), os.path.join(grubd, "x86_64-efi"))
    if c.get("tco"):
        cfg, envset = tco_cfg(c, work, bootfs)
    else:
        cfg, envset = demo_cfg(c, work, bootfs, demo)
    with open(os.path.join(grubd, "grub.cfg"), "w") as f:
        f.write(cfg)
    run(["grub-script-check", os.path.join(grubd, "grub.cfg")])
    genv = os.path.join(grubd, "grubenv")
    run(["grub-editenv", genv, "create"])
    run(["grub-editenv", genv, "set"] + envset)
    return finish_disk(work, bootfs)


TCO_TARGET = "uno-vmm-target"


def lock_prelude():
    # test only: SMI_EN (PMBASE 0x600 + 0x30) |= TCO_EN (bit 13: bit 1 of the 4th hex digit), then TCO1_CNT =
    # TCO_LOCK | TMR_HLT. GRUB has no OR: the digit goes through a table, as uno_tco_bit1 does the other way.
    lock = ["insmod regexp", "inl -v uno_ls 0x630", "set uno_lh=", "set uno_ln=", "set uno_ll=",
            "regexp --set=1:uno_lh --set=2:uno_ln --set=3:uno_ll '^(.*)(.)(...)$' \"$uno_ls\"",
            "if [ -z \"$uno_ln\" ]; then", "  set uno_ln=0",
            "  if regexp '^...$' \"$uno_ls\"; then set uno_ll=\"$uno_ls\"; fi",
            "  if regexp '^..$' \"$uno_ls\"; then set uno_ll=\"0$uno_ls\"; fi",
            "  if regexp '^.$' \"$uno_ls\"; then set uno_ll=\"00$uno_ls\"; fi", "fi", "set uno_lm=$uno_ln"]
    for a, b in (("0", "2"), ("1", "3"), ("4", "6"), ("5", "7"), ("8", "a"), ("9", "b"), ("c", "e"), ("d", "f")):
        lock.append("if [ \"$uno_ln\" = %s ]; then set uno_lm=%s; fi" % (a, b))
    lock += ["outl 0x630 0x${uno_lh}${uno_lm}${uno_ll}", "outw 0x668 0x1800", "inl -v uno_ls2 0x630",
             "inw -v uno_lc 0x668", "echo \"UNO-TEST: lock: SMI_EN $uno_ls -> $uno_ls2, TCO1_CNT $uno_lc\""]
    return "\n".join(lock) + "\n"


def tco_cfg(c, work, bootfs):
    """grub.cfg as on the demo server for the 4.12 window: Ubuntu's header with its one-time next_entry, Ubuntu (stand-in) as
    entry 0, a 43_uno_vmm-shaped one-time seL4 entry (its loader.img is garbage: the kernel stops, nothing feeds the
    timer), then the output of hw/demo-node/44_uno_tco."""
    conf = os.path.join(work, "tco.conf")
    with open(conf, "w") as f:
        f.write("UNO_TCO_PMBASE=%s\nUNO_TCO_RCBA=fed1c001\nUNO_TCO_ARM_S=%d\nUNO_TCO_TEST_S=%d\nUNO_TCO_UBUNTU=ubuntu-stand-in\n"
                % (c.get("pmbase", "601"), TCO_S, TCO_S))
    test_ubuntu = "\techo '%s'\n\tsleep 200\n\thalt\n" % TCO_UBUNTU_TEST
    env = dict(os.environ, UNO_TCO_CONF=conf, UNO_TCO_TEST_ROOT=bootfs, UNO_TCO_TEST_UBUNTU=test_ubuntu)
    r = subprocess.run(["sh", os.path.join(ROOT, "hw", "demo-node", "44_uno_tco")], env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    if r.returncode != 0 or "--id 'uno-tco-arm'" not in r.stdout:
        raise SystemExit("[grub] 44_uno_tco made no entry:\n%s%s" % (r.stdout, r.stderr))
    header = ("if [ -s $prefix/grubenv ]; then\n  set have_grubenv=true\n  load_env\nfi\n"
              "if [ \"${next_entry}\" ] ; then\n  set default=\"${next_entry}\"\n  set next_entry=\n  save_env next_entry\n"
              "  set boot_once=true\nelse\n  set default=\"ubuntu-stand-in\"\nfi\n"
              "set timeout_style=menu\nset timeout=3\n")
    ubuntu = ("menuentry 'Ubuntu (stand-in)' --id 'ubuntu-stand-in' {\n\techo '%s'\n\tsleep %d\n\thalt\n}\n"
              % (UBUNTU, c.get("ubuntu_sleep", 3)))
    target = ("menuentry '%s' --id '%s' {\n\tset fallback='ubuntu-stand-in'\n"
              "\tif [ -s \"$prefix/grubenv\" ]; then\n\t\tload_env next_entry\n\tfi\n"
              "\tif [ -n \"${next_entry}\" ]; then\n\t\techo 'target: next_entry not cleared'\n\t\tsleep 10\n\telse\n"
              "\t\tinsmod part_gpt\n\t\tinsmod ext2\n\t\tsearch --no-floppy --file --set=root /uno-demo/sel4_32.elf\n"
              "\t\techo '%s'\n\t\tmultiboot2 /uno-demo/sel4_32.elf\n\t\tmodule2 /uno-demo/loader.img\n\t\tboot\n\tfi\n}\n"
              % (TCO_TARGET, TCO_TARGET, TCO_TARGET_BOOT))
    cfg = header + ubuntu + target + r.stdout
    if c.get("locked"):
        cfg = header + lock_prelude() + ubuntu + target + r.stdout
    if c.get("nibble"):
        lines = ["insmod regexp"]
        for v, pat, _, _ in NIBBLE:
            lines.append("uno_tco_clr '%s' '%s'" % (v, NIB_PAT[pat]))
            lines.append("echo \"NIB %s %s -> [$uno_out] $uno_chg\"" % (v, pat))
        lines += ["echo 'NIB done'", "sleep 2", "halt"]
        cfg = header + r.stdout + "\n".join(lines) + "\n" + ubuntu
    return cfg, ["next_entry=%s" % c["next"], "uno_tco_then=%s" % c.get("then", "")]


def demo_cfg(c, work, bootfs, demo):
    conf = os.path.join(work, "boot.conf")
    with open(conf, "w") as f:
        f.write("UNO_DEMO_PMBASE=%s\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=%s\nUNO_DEMO_GRUB_TIMEOUT_S=%d\n"
                "UNO_DEMO_UBUNTU=ubuntu-stand-in\nUNO_DEMO_TRIES=3\n" % (c.get("pmbase", "601"), CMOS_INDEX, c.get("grub_s", 60)))
    env = dict(os.environ, UNO_DEMO_CONF=conf, UNO_DEMO_DIR=demo, UNO_DEMO_TEST_ROOT=bootfs)
    r = subprocess.run(["sh", os.path.join(ROOT, "hw", "demo-node", "45_uno_demo")], env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    if r.returncode != 0 or "--id 'uno-demo-sel4'" not in r.stdout:
        raise SystemExit("[grub] 45_uno_demo made no entry:\n%s%s" % (r.stdout, r.stderr))
    # A stand-in for Ubuntu's grub.cfg: its header's shape (grubenv, default 0, hidden menu), Ubuntu as entry 0,
    # then what update-grub appends from /etc/grub.d/45_uno_demo.
    cfg = ((lock_prelude() if c.get("locked") else "") + "if [ -s $prefix/grubenv ]; then\n  set have_grubenv=true\n  load_env\nfi\n"
           "set default=\"0\"\nset timeout_style=hidden\nset timeout=0\n"
           "menuentry 'Ubuntu (stand-in)' --id 'ubuntu-stand-in' {\n"
           "\techo \"UNO-TEST: secure boot lockdown [$lockdown] shim_lock [$shim_lock]\"\n\techo '%s'\n\tsleep %d\n%s}\n%s"
           % (UBUNTU, c.get("ubuntu_sleep", 3), deploy_standin() if c.get("deploy") else "\thalt\n", r.stdout))
    return cfg, ["uno_mode=%s" % c.get("mode", "sel4"), "uno_tries=0"]


def deploy_standin():
    """What hw/demo-node/uno-demo-node.sh deploy does to the next boot, in GRUB: counter 0, the CMOS mark 00
    (uno_mode stays sel4); then a reboot, as the admin's after the deploy."""
    return ("\techo '%s: uno_tries=0, CMOS %s = 00, reboot'\n\tinsmod iorw\n\tset uno_tries=0\n\tsave_env uno_tries\n"
            "\toutb 0x70 %s\n\toutb 0x71 0x00\n\tsleep 2\n\treboot\n" % (DEPLOY_STANDIN, CMOS_INDEX, CMOS_INDEX))


BOOT_MB = [96]  # the /boot partition; spark-maint: 256 (Spark's loader.img is ~100 MB)


def finish_disk(work, bootfs):
    esp, bootp, img = (os.path.join(work, n) for n in ("esp.img", "boot.img", "disk.img"))
    for f in (esp, bootp, img):
        if os.path.exists(f):
            os.remove(f)
    early = os.path.join(work, "esp-grub.cfg")
    with open(early, "w") as f:  # Ubuntu's ESP grub.cfg finds /boot by UUID; here by label
        f.write("search --no-floppy --label unoboot --set=root\nset prefix=($root)'/grub'\nconfigfile $prefix/grub.cfg\n")
    run(["truncate", "-s", "64M", esp])
    run(["mformat", "-i", esp, "-F", "-v", "ESP", "::"])
    run(["mmd", "-i", esp, "::/EFI", "::/EFI/BOOT", "::/EFI/ubuntu"])
    for d in ("BOOT", "ubuntu"):
        run(["mcopy", "-i", esp, GRUB_SIGNED, "::/EFI/%s/grubx64.efi" % d])
        run(["mcopy", "-i", esp, early, "::/EFI/%s/grub.cfg" % d])
    run(["mcopy", "-i", esp, SHIM, "::/EFI/BOOT/BOOTX64.EFI"])
    run(["mcopy", "-i", esp, SHIM, "::/EFI/ubuntu/shimx64.efi"])
    boot_mb = BOOT_MB[0]
    run(["truncate", "-s", "%dM" % boot_mb, bootp])
    run(["mke2fs", "-q", "-t", "ext4", "-L", "unoboot", "-d", bootfs, "-F", bootp])
    run(["truncate", "-s", "%dM" % (64 + boot_mb + 3), img])
    run(["sgdisk", "-n", "1:2048:+64M", "-t", "1:ef00", "-c", "1:ESP", "-n", "2:0:+%dM" % boot_mb,
         "-t", "2:8300", "-c", "2:boot", img], stdout=subprocess.DEVNULL)
    # (sgdisk -q writes nothing: no -q.) Check the table before using it.
    pt = subprocess.run(["sgdisk", "-p", img], stdout=subprocess.PIPE, text=True).stdout
    if not re.search(r"^\s+2\s+133120\s", pt, re.M):
        raise SystemExit("[grub] partition table not written:\n" + pt)
    run(["dd", "if=%s" % esp, "of=%s" % img, "bs=1M", "seek=1", "conv=notrunc", "status=none"])
    run(["dd", "if=%s" % bootp, "of=%s" % img, "bs=1M", "seek=65", "conv=notrunc", "status=none"])
    os.remove(esp)
    os.remove(bootp)
    return img


def read_grubenv(img, work):
    part = os.path.join(work, "boot-after.img")
    run(["dd", "if=%s" % img, "of=%s" % part, "bs=1M", "skip=65", "count=%d" % BOOT_MB[0], "status=none"])
    r = subprocess.run(["debugfs", "-R", "cat /grub/grubenv", part], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       text=True)
    os.remove(part)
    return {k: v for k, _, v in (l.partition("=") for l in r.stdout.splitlines() if "=" in l and not l.startswith("#"))}


class Qmp:
    def __init__(self, path, deadline):
        self.sock, self.buf = None, b""
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(path)
                self.sock = s
                break
            except OSError:
                time.sleep(0.1)
        if not self.sock:
            raise RuntimeError("no QMP socket")
        self.sock.sendall(b'{"execute": "qmp_capabilities"}\n')
        self.sock.setblocking(False)

    def events(self):
        try:
            while True:
                d = self.sock.recv(65536)
                if not d:
                    break
                self.buf += d
        except (BlockingIOError, OSError):
            pass
        out = []
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if "event" in m:
                out.append(m)
        return out


def judge(case, boots, ev, proc_alive=False):
    if case == "locked-fail":
        if not ev["silent_t"]:
            return None
        t0 = ev["silent_t"][0]
        rst = [t for t in ev["wd_t"] + ev["rst_t"] if t > t0]
        if not rst:
            return None
        dt = min(rst) - t0
        ok = ev["pd_locked"] >= 1 and ALIVE_S - 1.5 <= dt <= ALIVE_S + 1.5
        return ("PASS" if ok else "FAIL"), ("the PD saw SMI LOCKED ON %d, reset %.1f s after the last alive (window %.1f..%.1f: "
                                            "alive_timeout %d s, counted to the first expiry)"
                                            % (ev["pd_locked"], dt, ALIVE_S - 1.5, ALIVE_S + 1.5, ALIVE_S))
    """boots: one dict per GRUB decision, in order. None: not decided yet."""
    go = [b["go"] for b in boots]
    if case in ("fail", "hang"):
        if len(go) < 4 or (go[3] == "ubuntu" and not ev["ubuntu"]):
            return None  # the 4th decision is printed before Ubuntu's entry runs: wait for it
        want = ["sel4", "sel4", "sel4", "ubuntu"]
        tries = [b["tries"] for b in boots[:4]]
        ok = go[:4] == want and tries == ["1", "2", "3", "3"] and ev["ubuntu"] and ev["wd"] >= 3
        if case == "hang":
            ok = ok and ev["grub_armed"] >= 3 and ev["wdog_armed"] == 0
        return ("PASS" if ok else "FAIL"), "boots %s, tries %s, TCO resets %d, GRUB armed %d, PD armed %d, ubuntu %s" % (
            go[:4], tries, ev["wd"], ev["grub_armed"], ev["wdog_armed"], ev["ubuntu"])
    if case == "healthy":
        if len(go) < 4:
            return None
        cms = [b["cm"] for b in boots[:4]]
        tries = [b["tries"] for b in boots[:4]]
        ok = go[:4] == ["sel4"] * 4 and tries == ["1"] * 4 and cms[1:] == ["a5"] * 3
        return ("PASS" if ok else "FAIL"), "boots %s, cmos %s, tries %s (TCO resets %d)" % (go[:4], cms, tries, ev["wd"])
    if case == "maint":
        if len(go) < 2 or not ev["ubuntu"]:
            return None
        ok = go[:2] == ["sel4", "ubuntu"] and boots[1]["cm"] == "5a" and boots[1]["maint"] == "1" and boots[1]["tries"] == "0"
        return ("PASS" if ok else "FAIL"), "boots %s, second boot cmos %s maintenance %s tries %s" % (
            go[:2], boots[1]["cm"], boots[1]["maint"], boots[1]["tries"])
    if case == "mismatch":
        if not ev["ubuntu"]:
            return None
        ok = ev["not_armed"] >= 1 and ev["wdog_armed"] == 0 and ev["grub_armed"] == 0
        return ("PASS" if ok else "FAIL"), "GRUB refused to arm (%d), seL4 never started (PD armed %d), Ubuntu reached" % (
            ev["not_armed"], ev["wdog_armed"])
    if case == "badimage":
        if not ev["ubuntu"] or proc_alive:
            return None
        ok = ev["grub_armed"] >= 1 and ev["not_loaded"] >= 1 and ev["wd"] == 0 and ev["wdog_armed"] == 0
        return ("PASS" if ok else "FAIL"), ("GRUB armed %d, image refused %d, Ubuntu stayed up 45 s past arming with "
                                            "no TCO reset (resets %d)" % (ev["grub_armed"], ev["not_loaded"], ev["wd"]))
    if case == "tco-nibble":
        if not ev["nib_done"]:
            return None
        bad = [(v, pat, ev["nib"].get("%s %s" % (v, pat)), [want, chg]) for v, pat, want, chg in NIBBLE
               if ev["nib"].get("%s %s" % (v, pat)) != [want, chg]]
        return ("PASS" if not bad else "FAIL"), ("%d of %d values right%s" % (len(NIBBLE) - len(bad), len(NIBBLE),
                                                 ("; wrong: %s" % bad) if bad else ""))
    if case in ("tco-chain", "tco-test", "tco-locked"):
        if not ev["ubuntu"]:
            return None
        arm = ev["tco_armed"]
        ran = ev["target_boot"] == 1 if case == "tco-chain" else ev["ubuntu_test"] == 1
        if case == "tco-locked":
            # the firmware's SMI at the first expiry resets the guest (OVMF does, as the demo server's BIOS): a guest reset
            # at TCO_S / 2, or the chipset's at TCO_S
            rst = [t for t in ev["wd_t"] + ev["rst_t"] if arm and t > arm[0]["t"]]
            t_rst = min(rst) if rst else None
            lo = TCO_S // 2 - 2
            ok = (len(arm) == 1 and ran and t_rst is not None and arm[0]["smi"] == "locked-on" and arm[0]["first"]
                  and arm[0]["ms"] == TCO_S * 500 and ev["ubuntu_t"][0] > t_rst)
        else:
            t_rst = ev["wd_t"][0] if ev["wd_t"] else None
            lo = TCO_S - 2
            ok = len(arm) == 1 and ran and ev["wd"] == 1 and t_rst is not None and ev["ubuntu_t"][0] > t_rst
        dt = (t_rst - arm[0]["t"]) if (arm and t_rst is not None) else -1
        ok = ok and lo <= dt <= TCO_S + 3
        return ("PASS" if ok else "FAIL"), ("GRUB armed %d (%s), %s ran %s, TCO reset %.1f s after arming (window %d..%d), "
                                            "then Ubuntu (default)" % (len(arm), arm[0] if arm else "-",
                                            "target" if case == "tco-chain" else "Ubuntu test", ran, dt, lo, TCO_S + 3))
    if case == "tco-mismatch":
        if not ev["ubuntu"] or proc_alive:
            return None
        ok = ev["tco_not"] >= 1 and not ev["tco_armed"] and ev["target_boot"] == 0 and ev["wd"] == 0
        return ("PASS" if ok else "FAIL"), ("not armed %d, target ran %d, Ubuntu reached and stayed 45 s, resets %d"
                                            % (ev["tco_not"], ev["target_boot"], ev["wd"]))
    if case == "spark-maint-early":
        hl = ev["healthy_t"]
        if len(go) >= 2 and go[1] != "ubuntu":
            return "FAIL", ("boots %s: boot 2 read cmos [%s] and went %s - the maintenance mark was overwritten; healthy "
                            "lines in boot 1: %d; POST %s" % (go[:2], boots[1]["cm"], go[1],
                                                              len([t for t in hl if t < ev["boot_t"][1]]), ev["post"]))
        if len(go) < 3 or not hl or hl[-1] < ev["boot_t"][2]:
            return None
        post = ev["post"]
        rst = [t for t in ev["wd_t"] + ev["rst_t"] if post and t > post[0]]
        dt = (min(rst) - post[0]) if rst else -1
        b1 = boots[1]
        early_h = len([t for t in hl if t < ev["boot_t"][1]])
        ok = (go[:3] == ["sel4", "ubuntu", "sel4"] and (b1["cm"], b1["maint"], b1["tries"]) == ("5a", "1", "0")
              and early_h == 0 and ev["pre_hs"] == 0 and post and post[0] - ev["alive_t"][0] >= 10 and post and post[1] == 200 and ev["maint_line"] >= 1
              and 0 < dt <= 30 and ev["deploy"] >= 1 and boots[2]["tries"] == "1")
        return ("PASS" if ok else "FAIL"), ("boots %s; boot 1: no visitor, POST /admin/maintenance %s at %.0f s as its "
                                            "first handshake (bare handshakes before it: %d; %.0f s after the first alive), healthy lines in boot 1: %d, "
                                            "reset %.1f s later; boot 2: cmos %s maintenance %s tries %s; deploy "
                                            "stand-in %d; boot 3 tries %s, healthy at %.0f s" % (
            go[:3], post[1] if post else "-", post[0] if post else -1, ev["pre_hs"],
            (post[0] - ev["alive_t"][0]) if post and ev["alive_t"] else -1, early_h, dt, b1["cm"], b1["maint"],
            b1["tries"], ev["deploy"], boots[2]["tries"], hl[-1]))
    if case == "spark-maint":
        hl = ev["healthy_t"]
        if len(go) < 3 or len(hl) < 2 or hl[1] < ev["boot_t"][2]:
            return None
        post = ev["post"]
        rst = [t for t in ev["wd_t"] + ev["rst_t"] if post and t > post[0]]
        dt = (min(rst) - post[0]) if rst else -1
        b1 = boots[1]
        ok = (go[:3] == ["sel4", "ubuntu", "sel4"] and (b1["cm"], b1["maint"], b1["tries"]) == ("5a", "1", "0")
              and boots[2]["tries"] == "1" and post and post[1] == 200 and ev["maint_line"] >= 1 and 0 < dt <= 30
              and ev["deploy"] >= 1)
        return ("PASS" if ok else "FAIL"), ("boots %s; healthy at %.0f s; POST /admin/maintenance %s at %.0f s, reset %.1f s "
                                            "later; boot 2: cmos %s maintenance %s tries %s; deploy stand-in %d; boot 3 "
                                            "tries %s, healthy again at %.0f s" % (
            go[:3], hl[0], post[1] if post else "-", post[0] if post else -1, dt, b1["cm"], b1["maint"], b1["tries"],
            ev["deploy"], boots[2]["tries"], hl[1]))
    if case == "secureboot":
        if not ev["ubuntu"]:
            return None
        ok = ev["wdog_armed"] == 0 and ev["grub_armed"] == 0 and ev["sb_on"]
        return ("PASS" if ok else "FAIL"), "Secure Boot on (%s): GRUB armed %d, seL4 started %d, Ubuntu reached; %s" % (
            ev["sb_on"], ev["grub_armed"], ev["wdog_armed"], "; ".join(ev["errors"][:3]) or "no GRUB error lines")
    if case == "off":
        if not ev["ubuntu"]:
            return None
        ok = ev["off"] and not go and ev["wdog_armed"] == 0
        return ("PASS" if ok else "FAIL"), "uno_mode=ubuntu: Ubuntu, no seL4 (PD armed %d)" % ev["wdog_armed"]
    return "FAIL", "unknown case"


def tls(port, req=None, timeout=5):
    """One TLS handshake with the edge on 127.0.0.1 (the emulator's test certificate: not checked), optionally a
    request; the HTTP status, 0 for a bare handshake, None when it failed."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname="spark.test") as t:
                if req is None:
                    return 0
                t.sendall(req)
                d = b""
                while b"\r\n" not in d:
                    c = t.recv(4096)
                    if not c:
                        break
                    d += c
                m = re.match(rb"HTTP/1\.1 (\d+)", d)
                return int(m.group(1)) if m else None
    except (OSError, ssl.SSLError):
        return None


def visitor_start(a, ev, t0, early=False):
    """spark-maint's outside world: a handshake every 3 s while the boot is not healthy; once the first boot is,
    POST /admin/maintenance with the token (once). early (spark-maint-early): no visitor in the first boot - the POST
    goes as soon as the edge answers, as its first handshake; bare handshakes only from boot 3 on."""
    import threading
    req = ("POST /admin/maintenance HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer %s\r\n"
           "Content-Length: 0\r\nConnection: close\r\n\r\n" % a.token).encode()

    def run_early():
        # the bug needs alives >= 3 on the POST's tick (one alive per 5 s status line): POST 12 s after the first alive,
        # as an admin who saw something wrong in a fresh image's log; still no handshake before it, so never healthy
        while not ev["alive_t"]:
            time.sleep(0.5)
        time.sleep(max(0.0, ev["alive_t"][0] + 12 - (time.time() - t0)))
        while ev["post"] is None:
            st = tls(a.port, req)  # None until the edge listens (slirp accepts, the guest closes)
            if st is not None:
                ev["post"] = (time.time() - t0, st)
                print("[grub] %6.1f s  POST /admin/maintenance -> %s (first handshake, not healthy yet: %d healthy "
                      "lines)" % (ev["post"][0], st, len(ev["healthy_t"])), flush=True)
            else:
                time.sleep(1)
        while len(ev["boot_t"]) < 3:
            time.sleep(1)
        while ev["healthy_t"] and ev["healthy_t"][-1] < ev["boot_t"][2] or not ev["healthy_t"]:
            tls(a.port)
            time.sleep(3)

    def run():
        while True:
            hl = len(ev["healthy_t"])
            if hl >= 1 and ev["post"] is None:
                req = ("POST /admin/maintenance HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer %s\r\n"
                       "Content-Length: 0\r\nConnection: close\r\n\r\n" % a.token).encode()
                st = tls(a.port, req)
                ev["post"] = (time.time() - t0, st)
                print("[grub] %6.1f s  POST /admin/maintenance -> %s" % (ev["post"][0], st), flush=True)
            elif hl < 2:
                tls(a.port)
            else:
                return
            time.sleep(3)
    threading.Thread(target=run_early if early else run, daemon=True).start()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--img", help="the wdog stand's loader.img (short alive timeout)")
    ap.add_argument("--kernel")
    ap.add_argument("--spark-dir", help="spark-maint: Spark's emulator image directory (sel4_32.elf, loader.img, netlog.json)")
    ap.add_argument("--port", type=int, default=18443, help="spark-maint: 127.0.0.1 port forwarded to the edge")
    ap.add_argument("--token", default="demo-admin", help="spark-maint: the emulator image's admin token")
    ap.add_argument("--case", required=True, choices=sorted(CASES))
    ap.add_argument("--work", required=True)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--results", default="")
    a = ap.parse_args()
    spark = CASES[a.case].get("spark", False)
    if spark:
        if not a.spark_dir:
            raise SystemExit("[grub] %s needs --spark-dir" % a.case)
        a.img, a.kernel = os.path.join(a.spark_dir, "loader.img"), os.path.join(a.spark_dir, "sel4_32.elf")
        with open(os.path.join(a.spark_dir, "netlog.json")) as f:
            pub = json.load(f)["pub"]
        a.timeout = max(a.timeout, CASES[a.case].get("timeout", 0))
        BOOT_MB[0] = 256
    elif not (a.img and a.kernel):
        raise SystemExit("[grub] --img and --kernel are needed")
    sb = CASES[a.case].get("sb", False)
    code, vars_src = (OVMF_CODE_SB, OVMF_VARS_SB) if sb else (OVMF_CODE, OVMF_VARS)
    for f in (SHIM, GRUB_SIGNED, code, vars_src):
        if not os.path.exists(f):
            raise SystemExit("[grub] missing %s" % f)
    os.makedirs(a.work, exist_ok=True)
    img = build_disk(a, a.case, a.work)
    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    t_lock = time.time()
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            if time.time() - t_lock > 1800:
                raise SystemExit("[grub] QEMU lock busy for 30 min")
            time.sleep(5)
    vars_fd = os.path.join(a.work, "OVMF_VARS.fd")
    shutil.copy(vars_src, vars_fd)
    serial, qmp_path = os.path.join(a.work, "serial.log"), os.path.join(a.work, "qmp.sock")
    for f in (serial, qmp_path):
        if os.path.exists(f):
            os.remove(f)
    qemu = ["qemu-system-x86_64", "-machine", "q35,smm=on" if sb else "q35", "-accel", "kvm", "-cpu", "host", "-smp", "1", "-m", "1G",
            "-display", "none", "-vga", "std", "-nic", "none",
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % code,
            "-drive", "if=pflash,format=raw,file=%s" % vars_fd,
            "-drive", "file=%s,format=raw,if=ide" % img,
            "-fw_cfg", "name=opt/uno/wdog,string=%s" % CASES[a.case]["scn"],
            "-serial", "file:%s" % serial, "-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    if sb:
        qemu += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    if spark:
        # Spark's machine (its scripts/wdog_scenarios.py, uno-vmm spark_img_reset.py): IOMMU, igb behind a root port,
        # 4 GiB, the edge's public port on 127.0.0.1 only
        qemu[qemu.index("-m") + 1] = "4G"
        qemu[qemu.index("-cpu") + 1] = "host,host-phys-bits-limit=35"
        i = qemu.index("-nic")
        del qemu[i:i + 2]
        qemu += ["-global", "q35-pcihost.pci-hole64-size=%d" % (1 << 30), "-device", "intel-iommu",
                 "-device", "pcie-root-port,id=rp1,bus=pcie.0,chassis=1,addr=0x1c.0,multifunction=on",
                 "-device", "pcie-root-port,id=rp2,bus=pcie.0,chassis=2,addr=0x1c.1",
                 "-netdev", "user,id=n0,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:%s" % (a.port, pub),
                 "-device", "igb,id=nic0,netdev=n0,bus=rp2,mac=52:54:00:12:34:56"]
    print("[grub] %s: %s" % (a.case, " ".join(qemu)), flush=True)
    t0 = time.time()
    proc = subprocess.Popen(["timeout", "-k", "5", str(a.timeout + 30)] + qemu, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    qmp = Qmp(qmp_path, t0 + 20)
    boots, ev = [], {"wd": 0, "grub_armed": 0, "wdog_armed": 0, "not_armed": 0, "not_loaded": 0, "ubuntu": False, "off": False,
                    "sb_on": False, "errors": [],
                    "wd_t": [], "ubuntu_t": [], "tco_armed": [], "tco_first": 0, "rst_t": [], "silent_t": [], "pd_locked": 0, "tco_not": 0, "target_boot": 0, "ubuntu_test": 0,
                    "nib": {}, "nib_done": False, "healthy_t": [], "boot_t": [], "maint_line": 0, "deploy": 0, "post": None,
                    "pre_hs": 0, "alive_t": []}
    if spark:
        visitor_start(a, ev, t0, CASES[a.case].get("early", False))
    pos, buf, verdict, why = 0, "", None, ""
    try:
        while verdict is None:
            now = time.time()
            for m in qmp.events():
                if m["event"] == "WATCHDOG":
                    ev["wd"] += 1
                    ev["wd_t"].append(now - t0)
                    print("[grub] %6.1f s  QMP WATCHDOG" % (now - t0), flush=True)
                elif m["event"] in ("SHUTDOWN", "RESET"):
                    if m["event"] == "RESET":
                        ev["rst_t"].append(now - t0)
                    print("[grub] %6.1f s  QMP %s %s" % (now - t0, m["event"], json.dumps(m.get("data"))), flush=True)
            if os.path.exists(serial):
                with open(serial, "rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                pos += len(chunk)
                buf += chunk.decode("utf-8", "replace")
                buf = buf.replace("\r", "\n")
                *lines, buf = buf.split("\n")
                for l in lines:
                    l = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", l).strip()
                    if not l:
                        continue
                    m = DECIDE.search(l)
                    if m:
                        boots.append(dict(cm=m.group(1), tries=m.group(2), back=m.group(3), maint=m.group(4), go=m.group(5)))
                        ev["boot_t"].append(now - t0)
                    if SPARK_ALIVE in l:
                        ev["alive_t"].append(now - t0)
                    if SPARK_HEALTHY in l:
                        ev["healthy_t"].append(now - t0)
                    if SPARK_MAINT in l:
                        ev["maint_line"] += 1
                    if DEPLOY_STANDIN in l:
                        ev["deploy"] += 1
                    if OFF.search(l):
                        ev["off"] = True
                    if GRUB_ARMED in l:
                        ev["grub_armed"] += 1
                    if NOT_LOADED in l:
                        ev["not_loaded"] += 1
                    if NOT_ARMED in l:
                        ev["not_armed"] += 1
                    if WDOG_ARMED in l:
                        ev["wdog_armed"] += 1
                    if UBUNTU in l:
                        ev["ubuntu"] = True
                        ev["ubuntu_t"].append(now - t0)
                    m2 = TCO_ARMED.search(l)
                    if m2:
                        ev["tco_armed"].append(dict(t=now - t0, ms=int(m2.group(1)), smi=m2.group(2), gcs=m2.group(3),
                                                    gcs2=m2.group(4), then=m2.group(5), first=ev["tco_first"] > 0))
                    if TCO_FIRST in l:
                        ev["tco_first"] += 1
                    for mn in NIB_RE.finditer(l):
                        ev["nib"]["%s %s" % (mn.group(1), mn.group(2))] = [mn.group(3), int(mn.group(4))]
                    if "NIB done" in l:
                        ev["nib_done"] = True
                    if TCO_NOT in l:
                        ev["tco_not"] += 1
                    if TCO_TARGET_BOOT in l:
                        ev["target_boot"] += 1
                    if TCO_UBUNTU_TEST in l:
                        ev["ubuntu_test"] += 1
                    if SB_ON.search(l):
                        ev["sb_on"] = True
                    if l.startswith("stub: silent from now"):
                        ev["silent_t"].append(now - t0)
                    if l.startswith("wdog: previous reset") and "LOCKED ON" in l:
                        ev["pd_locked"] += 1
                    if l.startswith("error") and len(ev["errors"]) < 8:
                        ev["errors"].append(l[:120])
                    if l.startswith(("uno-tco:", "UNO-TARGET", "target:")):
                        print("[grub] %6.1f s  %s" % (now - t0, l[:200]), flush=True)
                    elif l.startswith(("uno-demo:", "wdog:", "stub:", "UNO-TEST", "error", "hog:", "cellmgr: watchdog", "cellmgr: maintenance")) or "seL4" in l or "panic" in l.lower():
                        print("[grub] %6.1f s  %s" % (now - t0, l[:200]), flush=True)
            r = judge(a.case, boots, ev, proc.poll() is None)
            if r:
                verdict, why = r
            elif proc.poll() is not None:
                # Ubuntu's stand-in halts: QEMU exits; judge once more with all lines read
                time.sleep(0.5)
                verdict, why = judge(a.case, boots, ev) or ("FAIL", "QEMU exited (rc %s); boots %s" % (
                    proc.returncode, [b["go"] for b in boots]))
            elif now - t0 > a.timeout:
                verdict, why = "FAIL", "no result in %d s; boots %s, events %s" % (a.timeout, boots, ev)
            if verdict is None:
                time.sleep(0.2)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
    env = read_grubenv(img, a.work)
    print("[grub] grubenv after: %s" % " ".join("%s=%s" % kv for kv in sorted(env.items())), flush=True)
    if CASES[a.case].get("tco") and not CASES[a.case].get("nibble") and (env.get("next_entry") or env.get("uno_tco_then")):
        verdict, why = "FAIL", why + "; grubenv not one-time: next_entry [%s] uno_tco_then [%s]" % (
            env.get("next_entry"), env.get("uno_tco_then"))
    res = {"case": a.case, "verdict": verdict, "why": why, "boots": boots, "events": ev,
           "grubenv": {k: env.get(k) for k in ("uno_mode", "uno_tries", "next_entry", "uno_tco_then")}, "seconds": round(time.time() - t0),
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if a.results:
        with open(a.results, "a") as f:
            f.write(json.dumps(res) + "\n")
    print("[grub] %s %s: %s" % (verdict, a.case, why), flush=True)
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
