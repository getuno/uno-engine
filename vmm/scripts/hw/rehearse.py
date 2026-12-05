#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hardware rehearsal: boot one hardware variant in QEMU the way the test server boots it, and
read the result from the screen.

  UEFI (OVMF)  ->  GRUB (the server's own grub modules)  ->  the menu entry that hw/43_uno_vmm
  generates for this variant (multiboot2 + module2, insmod all_video, gfxpayload)  ->  seL4

The variant directory is the one hw/mkvariant.sh makes and 'hw/uno-vmm-hw.sh install' would copy
to /boot/uno-vmm/ on the server. No virtio devices; the disk is a GPT image with an ESP and an
ext4 "/boot" partition, attached as AHCI/IDE. The verdict comes only from screenshots taken
through the QEMU monitor (a unix socket in the work directory) and turned back into text with the
console's own font (scripts/hw/screen.py). A serial log is kept for debugging and never used for
the verdict. The last screenshot is saved full size and reduced to 512x384 (what a BMC
screenshot of the server gives), and the reduced pictures are read back too.

What this does NOT reproduce of the server is listed in hw/README.md and docs/X1_G1_HW.md:
it is QEMU+KVM with nested VT-x, not hardware.
"""
import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import screen  # noqa: E402

ROOT = screen.ROOT
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"


def say(msg):
    print("[rehearse] %s" % msg, flush=True)


def run(cmd, **kw):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    if r.returncode != 0:
        raise SystemExit("[rehearse] %s failed:\n%s" % (" ".join(cmd[:3]), r.stdout))
    return r.stdout


def kvm_preflight():
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SystemExit("[rehearse] no read/write access to /dev/kvm (is the user in group kvm?)")
    try:
        nested = open("/sys/module/kvm_intel/parameters/nested").read().strip()
    except OSError:
        raise SystemExit("[rehearse] kvm_intel is not loaded: needs an Intel host with VT-x")
    if nested not in ("Y", "1"):
        raise SystemExit("[rehearse] kvm_intel.nested=%s: nested VT-x is off on this host" % nested)


def build_disk(variant_dir, work):
    """A GPT disk like the server's: partition 1 the ESP (FAT, GRUB as the removable-media
    loader), partition 2 an ext4 "/boot" filesystem with /uno-vmm/<variant>/. Returns the image
    path and the grub.cfg text."""
    variant = os.path.basename(os.path.normpath(variant_dir))
    bootfs = os.path.join(work, "bootfs")
    shutil.rmtree(bootfs, ignore_errors=True)
    dest = os.path.join(bootfs, "uno-vmm", variant)
    os.makedirs(dest)
    for f in ("sel4_32.elf", "loader.img", "variant.conf", "BUILD.txt", "SHA256SUMS"):
        shutil.copy(os.path.join(variant_dir, f), dest)
    run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=dest)

    # the menu entry, from the same generator that will run on the server
    env = dict(os.environ, UNO_VMM_BOOT_DIR=os.path.join(bootfs, "uno-vmm"), UNO_VMM_TEST_ROOT=bootfs,
               UNO_VMM_CONF=os.path.join(work, "no-such-conf"))
    r = subprocess.run(["sh", os.path.join(ROOT, "hw", "43_uno_vmm")], env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    entry_id = "uno-vmm-%s" % variant
    if r.returncode != 0 or ("--id '%s'" % entry_id) not in r.stdout:
        raise SystemExit("[rehearse] hw/43_uno_vmm made no entry %s:\n%s%s" % (entry_id, r.stdout, r.stderr))
    # What differs from the server's grub.cfg: the entry is chosen here by 'set default' (there
    # by grub-reboot, and the menu waits 5 s), entry 0 is a stand-in for Ubuntu (the entry's
    # fallback), and inside the entry the /boot device is found by 'search --file'.
    cfg = ("set timeout=0\nset default='%s'\n"
           "menuentry 'ubuntu-stand-in' --id 'ubuntu-stand-in' {\n"
           "\techo 'REHEARSAL: the fallback entry was reached (on the server this is Ubuntu)'\n"
           "\tsleep 5\n\thalt\n}\n%s" % (entry_id, r.stdout))
    cfg_path = os.path.join(work, "grub.cfg")
    open(cfg_path, "w").write(cfg)
    run(["grub-script-check", cfg_path])

    efi = os.path.join(work, "BOOTX64.EFI")
    run(["grub-mkstandalone", "-O", "x86_64-efi", "-o", efi, "boot/grub/grub.cfg=%s" % cfg_path])

    size_k = sum(os.path.getsize(os.path.join(dest, f)) for f in os.listdir(dest)) // 1024
    boot_mb = max(64, size_k // 1024 * 2 + 32)
    esp_mb = 64
    img = os.path.join(work, "disk.img")
    esp = os.path.join(work, "esp.img")
    bootp = os.path.join(work, "boot.img")
    for f in (img, esp, bootp):
        if os.path.exists(f):
            os.remove(f)
    run(["truncate", "-s", "%dM" % esp_mb, esp])
    run(["mformat", "-i", esp, "-F", "-v", "ESP", "::"])
    run(["mmd", "-i", esp, "::/EFI", "::/EFI/BOOT"])
    run(["mcopy", "-i", esp, efi, "::/EFI/BOOT/BOOTX64.EFI"])
    run(["truncate", "-s", "%dM" % boot_mb, bootp])
    run(["mke2fs", "-q", "-t", "ext4", "-L", "boot", "-d", bootfs, "-F", bootp])
    run(["truncate", "-s", "%dM" % (esp_mb + boot_mb + 3), img])
    run(["sgdisk", "-n", "1:2048:+%dM" % esp_mb, "-t", "1:ef00", "-c", "1:ESP",
         "-n", "2:0:+%dM" % boot_mb, "-t", "2:8300", "-c", "2:boot", img])
    run(["dd", "if=%s" % esp, "of=%s" % img, "bs=1M", "seek=1", "conv=notrunc", "status=none"])
    run(["dd", "if=%s" % bootp, "of=%s" % img, "bs=1M", "seek=%d" % (1 + esp_mb), "conv=notrunc", "status=none"])
    os.remove(esp)
    os.remove(bootp)
    return img, cfg


class Monitor:
    """QEMU human monitor on a unix socket."""

    def __init__(self, path, deadline):
        self.sock = None
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(path)
                self.sock = s
                break
            except OSError:
                time.sleep(0.2)
        if not self.sock:
            raise RuntimeError("no QEMU monitor at %s" % path)
        self.sock.settimeout(10)
        self._read_prompt()

    def _read_prompt(self):
        buf = b""
        while not buf.endswith(b"(qemu) "):
            d = self.sock.recv(4096)
            if not d:
                raise RuntimeError("QEMU monitor closed")
            buf += d
        return buf.decode(errors="replace")

    def cmd(self, line):
        self.sock.sendall(line.encode() + b"\n")
        return self._read_prompt()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--variant-dir", help="directory made by hw/mkvariant.sh (makes a server-like GPT disk: ESP + ext4 /boot)")
    ap.add_argument("--image", help="boot this ready disk image instead (a USB stick made by hw/mkusb.sh; B's N0): "
                    "the image is copied into the work directory, the original stays as it was")
    ap.add_argument("--attach", default="ide", choices=("ide", "ahci", "nvme", "usb"),
                    help="how the disk is attached: ide (the server rehearsal, default), ahci (SATA), nvme, or usb "
                         "(usb-storage on a qemu-xhci controller: a stick in a laptop)")
    ap.add_argument("--name", help="name of the run for the artefacts (default: the variant's or the image's)")
    ap.add_argument("--work", required=True, help="work directory (disk image, monitor socket, logs)")
    ap.add_argument("--out", required=True, help="directory for screenshots and the result")
    ap.add_argument("--expect", required=True, help="regex that the screen text must match (PASS)")
    ap.add_argument("--fail", default=None, help="regex on the screen text that means FAIL")
    ap.add_argument("--timeout", type=int, default=300, help="seconds until the run is given up")
    ap.add_argument("--type-on", default=None, metavar="REGEX",
                    help="when the screen text matches this, press --type's keys once (the installer's question, "
                         "docs/INSTALLER_KEYBOARD.md; a keyboard from --extra, e.g. -device usb-kbd,bus=xhci0.0)")
    ap.add_argument("--type", default="", metavar="KEYS",
                    help="QEMU key names for --type-on, pressed one by one (HMP sendkey): 's t e r e t ret', 'esc'")
    ap.add_argument("--settle", type=int, default=6,
                    help="seconds the result must stay on the screen after it appeared")
    ap.add_argument("--pages", default=None, metavar="REGEX",
                    help="the result is shown as pages that follow one another: a regex with two groups, page "
                         "number and page count (e.g. 'page (\\d+)/(\\d+)'). Every page must be seen, each is "
                         "saved and must survive the 2:1 reduction (a screenshot of a page that does not, e.g. "
                         "one taken while a live page is being redrawn, is not counted: the page must come again)")
    ap.add_argument("--pages-timeout", type=int, default=240, help="seconds to wait for all pages")
    ap.add_argument("--font", default=None, help="the font header the screen is drawn with (default: fb/font8x16.h, "
                    "our console's; v-live's broker: Spark's cells/manager/font_vga8x16.h)")
    ap.add_argument("--canvas", action="store_true",
                    help="the screen may be bigger than 1024x768: read the 1024x768 canvas at its centre (v-live, the "
                         "broker on the loader's framebuffer); the artefacts keep the whole screen")
    ap.add_argument("--smp", type=int, default=1)
    ap.add_argument("--mem", default="3968M")
    ap.add_argument("--cpu", default="host,+vmx")
    ap.add_argument("--machine", default="pc,max-ram-below-4g=4G",
                    help="with --mem 3968M: all RAM below 4 GiB, ending at 0xf8000000 (see --no-fb-shim)")
    ap.add_argument("--no-fb-shim", action="store_true",
                    help="do not add the dummy display device that moves the framebuffer to 0xfa000000")
    ap.add_argument("--extra", default="", help="extra QEMU arguments (one string)")
    ap.add_argument("--ovmf-code", default=OVMF_CODE, help="OVMF code flash (Secure Boot: OVMF_CODE_4M.ms.fd)")
    ap.add_argument("--ovmf-vars", default=OVMF_VARS, help="OVMF variables to copy into the work directory "
                    "(Secure Boot with Microsoft keys: OVMF_VARS_4M.ms.fd, or one with a MokList, docs/USB_BOOT.md §4)")
    ap.add_argument("--vars-file", default=None, help="use this variables file in place (not copied): the run's "
                    "NVRAM persists between runs (MokManager enrolment, BootOrder)")
    a = ap.parse_args()

    kvm_preflight()
    for tool in ("grub-mkstandalone", "grub-script-check", "mformat", "mcopy", "mmd", "mtype", "mke2fs", "sgdisk",
                 "qemu-system-x86_64"):
        if not shutil.which(tool):
            raise SystemExit("[rehearse] %s not found" % tool)
    for f in (a.ovmf_code, a.vars_file or a.ovmf_vars):
        if not os.path.exists(f):
            raise SystemExit("[rehearse] %s not found (package ovmf)" % f)
    if a.smp > 10:
        raise SystemExit("[rehearse] at most 10 vCPUs on the shared server")

    if bool(a.variant_dir) == bool(a.image):
        raise SystemExit("[rehearse] give exactly one of --variant-dir and --image")
    variant = a.name or os.path.basename(os.path.normpath(a.variant_dir or re.sub(r"\.img$", "", a.image)))
    os.makedirs(a.work, exist_ok=True)
    os.makedirs(a.out, exist_ok=True)
    # One QEMU of this stream at a time (shared server); the same lock as scripts/x1/run_x86.py.
    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("[rehearse] another QEMU run of this stream is active (lock %s)" % lock.name)

    if a.variant_dir:
        img, cfg = build_disk(a.variant_dir, a.work)
        # a variant built with HW_AUTORESET_S > 0 resets the machine after showing its result
        m = re.search(r"^autoreset:\s*(\d+)", open(os.path.join(a.variant_dir, "BUILD.txt")).read(), re.M)
        autoreset = int(m.group(1)) if m else 0
        say("menu entry (hw/43_uno_vmm), as it will be on the server except for the 'search' line:")
        for l in cfg.splitlines():
            if re.search(r"menuentry|search|insmod|multiboot2|module2|gfxpayload|^\s*boot$", l):
                print("    " + l.strip())
    else:
        # a stick image: QEMU writes to the copy (OVMF may touch nothing, but the original is the artefact)
        img = os.path.join(a.work, "disk.img")
        shutil.copy(a.image, img)
        # a 4 GiB disk image leaves 4 GiB of dirty pages: the guest's first NVMe Flush is then a host fdatasync
        # of all of it, longer than OVMF's 5 s per command -> the loader's uno-state write fails with TIMEOUT
        # (26.11, the installed visit disk). Written out before QEMU starts.
        os.sync()
        note = a.image + ".txt"  # hw/mkusb.sh's description of the stick
        if os.path.exists(note):
            say("stick: " + open(note).read().strip().replace("\n", "\n       "))
        # the variant's autoreset is in its BUILD.txt on the stick's one partition (the ESP starts at 1 MiB)
        m = re.search(r"^autoreset:\s*(\d+)", subprocess.run(
            ["mtype", "-i", "%s@@1M" % a.image, "::/uno/*/BUILD.txt"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True).stdout, re.M)
        autoreset = int(m.group(1)) if m else 0
        say("image %s attached as %s%s" % (a.image, a.attach, ", autoreset %d s" % autoreset if autoreset else ""))
    if a.vars_file:
        vars_fd = a.vars_file
    else:
        vars_fd = os.path.join(a.work, "OVMF_VARS.fd")
        shutil.copy(a.ovmf_vars, vars_fd)
    mon_path = os.path.join(a.work, "mon.sock")
    serial_log = os.path.join(a.work, "serial.log")
    ppm = os.path.join(a.work, "screen.ppm")
    for f in (mon_path, serial_log, ppm):
        if os.path.exists(f):
            os.remove(f)

    qemu = ["qemu-system-x86_64", "-machine", a.machine, "-accel", "kvm", "-cpu", a.cpu, "-smp", str(a.smp),
            "-m", a.mem, "-display", "none", "-vga", "std", "-nic", "none", "-no-reboot",
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % a.ovmf_code,
            "-drive", "if=pflash,format=raw,file=%s" % vars_fd,
            ]
    disk = {
        "ide": ["-drive", "file=%s,format=raw,if=ide" % img],
        "ahci": ["-drive", "file=%s,format=raw,if=none,id=disk0" % img, "-device", "ahci,id=ahci0",
                 "-device", "ide-hd,bus=ahci0.0,drive=disk0"],
        # addr=0x9, as every other stand (the slot was not the cause of the TIMEOUT: the unsynced image copy was)
        "nvme": ["-drive", "file=%s,format=raw,if=none,id=disk0" % img, "-device", "nvme,drive=disk0,serial=UNO0001,addr=0x9"],
        # a stick: a removable usb-storage device on an xHCI controller, as a laptop's USB port
        "usb": ["-drive", "file=%s,format=raw,if=none,id=disk0" % img, "-device", "qemu-xhci,id=xhci0",
                "-device", "usb-storage,bus=xhci0.0,drive=disk0,removable=on"],
    }[a.attach]
    qemu += disk + [
            "-monitor", "unix:%s,server=on,wait=off" % mon_path,
            "-serial", "file:%s" % serial_log]
    if not a.no_fb_shim:
        # The server's framebuffer is at 0xfa000000 and x1-hw has that address built in. OVMF on
        # the "pc" machine opens its 32-bit PCI window at 4 GiB minus a power of two: with RAM
        # ending at 0xf8000000 the window is 0xf8000000-0xfc000000, and it hands out the largest
        # BAR first. A second, unused display with a 32 MiB BAR takes 0xf8000000; the real VGA
        # (16 MiB) lands at 0xfa000000. The G1 bench prints the address it got ("fb 0x...").
        qemu += ["-device", "secondary-vga,vgamem_mb=32"]
    qemu += a.extra.split()
    # 'timeout' ends QEMU even if this script is killed (a dropped SSH session must leave nothing running)
    cmd = ["timeout", "-k", "5", str(a.timeout + a.settle + 60 + (a.pages_timeout if a.pages else 0)
                                     + (autoreset + 160 if autoreset else 0))] + qemu
    say(" ".join(qemu))
    font = screen.load_font(a.font)

    def reads_back_small(image, text):
        return all(screen.read_text(screen.half(image, mode, phase), font, scale=1) == text
                   for mode, phase in (("box", 0), ("drop", 0), ("drop", 1)))

    t0 = time.time()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    deadline = t0 + a.timeout
    verdict, reason, text, last_shown = None, "", [], None
    typed = not a.type_on
    pages = {}
    try:
        mon = Monitor(mon_path, t0 + 20)

        def shot():
            if os.path.exists(ppm):
                os.remove(ppm)
            mon.cmd("screendump %s" % ppm)
            for _ in range(50):
                try:
                    img = screen.read_ppm(ppm)
                    return screen.centre(img) if a.canvas else img
                except (OSError, ValueError):
                    time.sleep(0.1)
            raise RuntimeError("screendump produced no picture")

        while True:
            if proc.poll() is not None:
                verdict, reason = "FAIL", "QEMU exited (rc %s) before a result was on the screen" % proc.returncode
                break
            image = shot()
            # before GRUB sets the mode the screen is not 1024x768: nothing to read yet
            text = screen.read_text(image, font) if (image.width, image.height) == (1024, 768) else []
            flat = screen.squash(text)
            head = " | ".join(l.strip() for l in text[:4] if l.strip())
            if not text:
                head = "(screen is %dx%d: firmware or GRUB, not our console yet)" % (image.width, image.height)
            if head != last_shown:
                say("%6.1f s  %s" % (time.time() - t0, head[:150]))
                last_shown = head
            if a.fail and re.search(a.fail, flat):
                verdict, reason = "FAIL", "the screen shows a failure (/%s/)" % a.fail
                break
            if not typed and re.search(a.type_on, flat):
                time.sleep(2)  # the keyboard PD's enumeration (QEMU: well under a second)
                for key in a.type.split():
                    mon.cmd("sendkey %s 60" % key)
                    time.sleep(0.25)
                say("%6.1f s  typed: %s" % (time.time() - t0, a.type))
                typed = True
                continue
            if re.search(a.expect, flat):
                t_seen = time.time() - t0
                time.sleep(a.settle)
                image = shot()
                text = screen.read_text(image, font)
                flat = screen.squash(text)
                if re.search(a.expect, flat) and not (a.fail and re.search(a.fail, flat)):
                    verdict = "PASS"
                    reason = "result on the screen after %.1f s, still there %d s later" % (t_seen, a.settle)
                else:
                    verdict, reason = "FAIL", "the result did not stay on the screen for %d s" % a.settle
                    break
                if a.pages:
                    # keep taking screenshots until every page has been seen
                    t_pages = time.time() + a.pages_timeout
                    total = None
                    unreadable = 0
                    while True:
                        m = re.search(a.pages, flat)
                        if m and (image.width, image.height) == (1024, 768):
                            k, total = int(m.group(1)), int(m.group(2))
                            # A page counts only if it reads back the same at half size (what a BMC
                            # screenshot gives). Pages that are redrawn while they are shown (the
                            # x1dbg panel, once a second) can be caught half drawn: wait for the next.
                            if k not in pages and not reads_back_small(image, text):
                                unreadable += 1
                            elif k not in pages:
                                pages[k] = (image, text)
                                say("%6.1f s  page %d/%d: %s" % (time.time() - t0, k, total,
                                                               " | ".join(l.strip() for l in text[1:4] if l.strip())[:120]))
                        if a.fail and re.search(a.fail, flat):
                            verdict, reason = "FAIL", "the screen shows a failure (/%s/)" % a.fail
                            break
                        if total and len(pages) == total:
                            reason += "; all %d pages seen" % total
                            break
                        if time.time() > t_pages or proc.poll() is not None:
                            verdict = "FAIL"
                            reason = "only pages %s of %s were seen in %d s (%d screenshots of a page did not read back " \
                                     "at half size)" % (sorted(pages), total, a.pages_timeout, unreadable)
                            break
                        time.sleep(2)
                        image = shot()
                        text = screen.read_text(image, font) if (image.width, image.height) == (1024, 768) else []
                        flat = screen.squash(text)
                break
            if time.time() > deadline:
                verdict, reason = "FAIL", "no result on the screen within %d s" % a.timeout
                break
            time.sleep(2)
        if verdict == "PASS" and autoreset:
            # -no-reboot: a reset ends QEMU. The image holds its result for `autoreset` seconds
            # (G1: whole rounds of pages, at least one), then resets.
            wait = autoreset + 150
            say("%6.1f s  the variant resets the machine %d s after its result: waiting up to %d s for QEMU to end"
                % (time.time() - t0, autoreset, wait))
            t_reset = time.time() + wait
            while proc.poll() is None and time.time() < t_reset:
                time.sleep(1)
            if proc.poll() is None:
                verdict, reason = "FAIL", "the machine did not reset itself (autoreset %d s)" % autoreset
            elif proc.returncode != 0:
                verdict, reason = "FAIL", "QEMU ended with status %s instead of a reset" % proc.returncode
            else:
                reason += "; the machine reset itself %.0f s after the result appeared" % (time.time() - t0 - t_seen)
        elapsed = time.time() - t0
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)  # 'timeout' passes it on to its QEMU
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    qemu_out = proc.stdout.read().decode(errors="replace").strip()
    if qemu_out:
        say("QEMU said: %s" % qemu_out[-600:])

    # artefacts: the last screenshot, full size and as a BMC screenshot would show it
    base = os.path.join(a.out, variant)
    small_ok = None
    files = {}
    if os.path.exists(ppm):
        image = screen.read_ppm(ppm)
        shutil.copy(ppm, base + "-screen.ppm")
        screen.write_png(base + "-screen.png", image)
        if a.canvas:
            image = screen.centre(image)
        files["screen"] = base + "-screen.png"
        open(base + "-screen.txt", "w").write("\n".join(text) + "\n")
        files["text"] = base + "-screen.txt"
        if (image.width, image.height) == (1024, 768):
            small_ok = True
            for mode, phase in (("box", 0), ("drop", 0), ("drop", 1)):
                small = screen.half(image, mode, phase)
                name = "%s-screen-512x384-%s%s.png" % (base, mode, phase if mode == "drop" else "")
                screen.write_png(name, small)
                files["512x384-%s%s" % (mode, phase if mode == "drop" else "")] = name
                # the reduced picture must read back as the same text (characters twice as small)
                if screen.read_text(small, font, scale=1) != text:
                    small_ok = False
    # the pages of a paged result: each one saved full size and reduced, each one read back
    page_texts = {}
    for k in sorted(pages):
        image, ptext = pages[k]
        page_texts[str(k)] = ptext
        screen.write_png("%s-screen-p%d.png" % (base, k), image)
        files["page%d" % k] = "%s-screen-p%d.png" % (base, k)
        open("%s-screen-p%d.txt" % (base, k), "w").write("\n".join(ptext) + "\n")
        for mode, phase in (("box", 0), ("drop", 0), ("drop", 1)):
            small = screen.half(image, mode, phase)
            if mode == "box":
                screen.write_png("%s-screen-p%d-512x384.png" % (base, k), small)
                files["page%d-512x384" % k] = "%s-screen-p%d-512x384.png" % (base, k)
            if screen.read_text(small, font, scale=1) != ptext:
                small_ok = False
    if verdict == "PASS" and small_ok is False:
        verdict, reason = "FAIL", "the text is not readable after the 2:1 reduction to 512x384"

    print()
    if pages:
        for k in sorted(pages):
            print("---- page %d (%s) ----" % (k, files["page%d" % k]))
            for l in pages[k][1]:
                print(l)
        print("---- end of pages ----")
    else:
        print("---- screen (%s) ----" % (files.get("screen") or "no screenshot"))
        for l in text:
            print(l)
        print("---- end of screen ----")
    result = {
        "ok": verdict == "PASS", "variant": variant, "verdict": verdict, "reason": reason,
        "seconds": round(elapsed, 1), "expect": a.expect, "fail": a.fail, "screen_text": text, "files": files,
        "pages": page_texts, "autoreset_s": autoreset,
        "reduced_512x384_reads_back": small_ok, "qemu": " ".join(qemu),
        "environment": "nested-kvm", "attach": a.attach, "image": a.image,
        "note": "rehearsal in QEMU+KVM (nested VT-x) with OVMF and GRUB, NOT hardware; the verdict is read from "
                "screenshots only",
    }
    json.dump(result, open(base + "-rehearsal.json", "w"), indent=1)
    say("serial log (debugging only, not used for the verdict): %s" % serial_log)
    say("screenshots: %s" % ", ".join(sorted(files.values())))
    say("512x384 reduction reads back as the same text: %s" % {True: "yes", False: "NO", None: "not checked"}[small_ok])
    say("%s: %s (%.1f s)" % (verdict, reason, elapsed))
    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
