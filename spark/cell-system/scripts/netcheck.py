#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark cell system with the gateway on the network: checks in QEMU (docs/NET_PHASE2.md).

The machine is the one of netlog/check.py: q35 + intel-iommu + an igb NIC at PCI 02:00.0 behind two root
ports, as on the server. QEMU's user networking forwards two local ports to the guest:
  127.0.0.1:PORT    tcp  ->  the link port (the broker PD; the gateway connects here)
  127.0.0.1:PORT+1  udp  ->  the network console of the netlog PD (netlog/client.py)
  127.0.0.1:PORT+3  tcp  ->  the data link (the broker's second port; an image built with SPARK_GUARDIAN=1 answers
                             on it, and the gateway gets SPARK_CELL_DATA=link:127.0.0.1:PORT+3)
  127.0.0.1:PORT+4  tcp  ->  the edge PD's public port, if the image has one (SPARK_EDGE=1; SPARK_EDGE_ADDR)
  127.0.0.1:PORT+5  tcp  ->  its plain HTTP port (80), if it has one (SPARK_EDGE_HTTP_ADDR)
An image with the Storage PD (SPARK_STORAGE=1: DIR/blk/fragment.xml) also gets the stand's NVMe, `-device nvme` at
00:04.0 over DIR/netcheck-disk.img (NETCHECK_DISK=FILE; made on first use: 512 MiB sparse (NETCHECK_DISK_MIB), GPT,
partition 1 named uno-fnd, zeroed - the Storage PD formats a blank partition; the file persists across runs, so a
second run replays the journal; remove it for a fresh disk; the default one, if smaller than NETCHECK_DISK_MIB, is made anew).

  netcheck.py gw DIR [options] -- <spark-gw arguments>
        boot the image in DIR (cell-system/out/x86_64_generic-release-net), wait until the broker listens,
        run `spark-gw --cell remote link:127.0.0.1:PORT <arguments>` against it with the image's link keys
        and exit with its status. The keys are what DIR holds: the shared key (DIR/link.key) and, for an image
        built with SPARK_LINK_GW_PUB=test, the control channel's (DIR/link-gw.key, DIR/link-node.pub - the
        gateway then speaks Noise KK first; docs/CONTROL_CHANNEL.md). NETCHECK_LINK=shared: the shared key
        only (a gateway from before the keys against a new image); NETCHECK_LINK=keys: the keys only
  netcheck.py faults DIR [options] -- <directory with the guests>
        the same machine for `spark-gw linkcheck`: what the link does when things go wrong (connection
        drops, clients without the key, garbage, a replayed session, two gateways, a silent path and -
        if DIR is a test image, ...-nettest - a broker that faults or hangs). Local port PORT+2 is the
        tool's proxy between the gateway and the system

  netcheck.py gate DIR [options] --expect refuse|devkey
        docs/IOMMU_GATE.md: the same image on a machine where the kernel runs WITHOUT an IOMMU (the caller says
        how, as for netlog/check.py noiommu: NETCHECK_IOMMU=none, or NETCHECK_QEMU_EXTRA with an extra DMAR
        table or disable_iommu). refuse: the cell manager must say so and not start, netlog must leave the
        NIC off, the broker must never get to listen. devkey (image built with SPARK_ALLOW_NO_IOMMU=1): the
        manager says so and starts anyway, the NIC is still off

  netcheck.py hold DIR [options]
        stage B4 "the node over the network" on the emulator (docs/HW_STAGE_B_SPLIT.md section 1): boot the image
        and keep it up for a gateway that is not this script's child - `servecheck --remote` from this host or
        another machine or container. The forwards listen on NETCHECK_FWD_ADDR (default 0.0.0.0: every address of
        this host; netcheck's other modes stay on 127.0.0.1) and the data link is ALSO on tcp PORT+1, next to the
        link as on the server (41500/41501); the entry on PORT+4. Prints the address to use and the servecheck
        variables (also DIR/netcheck-hold/node.env), then holds until --timeout, DIR/netcheck-hold/stop or SIGTERM.

Options: --accel tcg|kvm (default $QEMU_ACCEL or tcg), --port N (default 41500), --timeout S (for the
gateway command). Environment: SPARK_GW (the gateway binary). QEMU runs under the shared server's lock
(~/spark-qemu.lock) unless the caller already holds it. Logs: DIR/netcheck-<mode>/.

Under TCG the emulated CPU gets RDRAND (the broker draws its session secrets from it, as on the server),
and the gateway waits longer before it declares the system dead (SPARK_LINK_DEAD_S): an emulated manager
can keep the CPU from the broker for many seconds.
"""
import fcntl
import json
import os
import struct
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "netlog"))
import check as nlcheck  # noqa: E402  (netlog/check.py: the QEMU machine)


def die(msg):
    sys.stderr.write("netcheck.py: %s\n" % msg)
    sys.exit(2)


def qemu_lock():
    """One QEMU at a time on the shared build server (scripts/qemu-lock.sh does the same for shell scripts)."""
    path = os.environ.get("SPARK_QEMU_LOCK", os.path.expanduser("~/spark-qemu.lock"))
    if os.environ.get("SPARK_QEMU_LOCK_HELD") or path in ("", "none") or not os.path.exists(path):
        return None
    f = open(path, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.stderr.write("[qemu-lock] waiting for %s\n" % path)
        fcntl.flock(f, fcntl.LOCK_EX)
    os.environ["SPARK_QEMU_LOCK_HELD"] = "1"
    return f


def gpt_disk(path, mib, name):
    """A blank GPT disk image with one partition (from LBA 2048 to the end) called `name`, as the stand's run.sh
    makes with sgdisk - written here without gdisk (not every build host has it): protective MBR, primary and
    backup headers and partition arrays with their CRC32s. The partition itself stays zeroed: the Storage PD
    formats a blank partition (meta.py --format-blank is on by default)."""
    import binascii
    import uuid
    sectors = (mib << 20) // 512
    assert sectors > 2048 + 34 + 1
    first_usable, last_usable = 34, sectors - 34
    pstart, pend = 2048, last_usable

    def guid(u):  # GPT's mixed-endian GUID
        return u.bytes_le

    entry = guid(uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")) + guid(uuid.uuid4()) \
        + struct.pack("<QQQ", pstart, pend, 0) + name.encode("utf-16-le").ljust(72, b"\0")
    assert len(entry) == 128
    array = (entry + b"\0" * (128 * 127)).ljust(128 * 128, b"\0")  # 128 entries, 32 sectors
    array_crc = binascii.crc32(array) & 0xffffffff
    disk_guid = guid(uuid.uuid4())

    def header(my_lba, alt_lba, array_lba):
        h = struct.pack("<8sIIII", b"EFI PART", 0x00010000, 92, 0, 0) + struct.pack("<QQQQ", my_lba, alt_lba, first_usable, last_usable) \
            + disk_guid + struct.pack("<QIII", array_lba, 128, 128, array_crc)
        crc = binascii.crc32(h) & 0xffffffff
        return (h[:16] + struct.pack("<I", crc) + h[20:]).ljust(512, b"\0")

    # protective MBR: one 0xEE partition over the whole disk (CHS fields as sgdisk writes them)
    mbr = b"\0" * 446 + bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(sectors - 1, 0xFFFFFFFF)) \
        + b"\0" * 48 + b"\x55\xaa"
    with open(path, "wb") as f:
        f.truncate(sectors * 512)
        f.write(mbr)
        f.write(header(1, sectors - 1, 2))
        f.write(array)
        f.seek((sectors - 33) * 512)
        f.write(array)
        f.write(header(sectors - 1, 1, sectors - 33))


# The stand's NVMe disk (sparse: only what the journal wrote takes room on the host). 512 MiB since GAPS D1b step 2:
# the cell system's journal has the M1_SPEC mirror slots (2 x 2 MiB) and 16 MiB segments (cell-system/Makefile
# SPARK_FND_*), ~31 of them here - room for two checkpoints of the view and the tail between them.
NETCHECK_DISK_MIB = 512


def nvme_disk(d):
    """The QEMU arguments for the Storage PD's NVMe, or [] for an image without it (docs/DATA_LINK.md section 5.2)."""
    frag = os.path.join(d, "blk", "fragment.xml")
    if not os.path.isfile(frag):
        return []
    disk = os.environ.get("NETCHECK_DISK", os.path.join(d, "netcheck-disk.img"))
    mib = int(os.environ.get("NETCHECK_DISK_MIB", NETCHECK_DISK_MIB))
    if "NETCHECK_DISK" not in os.environ and os.path.isfile(disk) and os.path.getsize(disk) < mib << 20:
        # a disk of an older stand (64 MiB, its journal formatted with 64 KiB mirror slots: values up to ~56 KiB):
        # a formatted journal keeps its geometry, so the new one needs a new disk
        print("[netcheck] NVMe disk %s is %d MiB, the stand's is %d MiB (GAPS D1b journal geometry): made anew" % (disk, os.path.getsize(disk) >> 20, mib), flush=True)
        os.remove(disk)
    if not os.path.isfile(disk):
        import re
        name = re.search(r'partition_name="([^"]*)"', open(frag).read())
        name = name.group(1) if name else "uno-fnd"
        gpt_disk(disk, mib, name)
        print("[netcheck] new NVMe disk %s: %d MiB, GPT, partition 1 '%s' blank (the Storage PD formats it)" % (disk, mib, name), flush=True)
    return ["-device", "nvme,drive=hd,serial=FND_NVME_0001,addr=0x4.0",
            "-drive", "file=%s,if=none,format=raw,id=hd,cache=none" % disk]


def start(d, mode, o, bind="127.0.0.1", data_next=False):
    """bind: the host address the forwards listen on (the hold mode's NETCHECK_FWD_ADDR; every other mode 127.0.0.1).
    data_next: the data link also on tcp PORT+1, next to the link as on the server (41500/41501; the hold mode)."""
    port = o["port"]
    # PORT+3 -> the data link (fwd+1; docs/DATA_LINK.md section 5): forwarded always, listened to only by an
    # image with the guardian PD (SPARK_GUARDIAN=1)
    netdev = "user,id=n0,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:%s,hostfwd=udp:127.0.0.1:%d-10.0.2.15:%s,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:%d"
    netdev = netdev.replace("127.0.0.1", bind)
    cfg_path = os.path.join(d, "netlog.json")
    if not os.path.isfile(cfg_path):
        die("%s missing (build with SPARK_LINK=net)" % cfg_path)
    cfg = json.load(open(cfg_path))
    if not cfg.get("fwd"):
        die("the image in %s was built without a link port (SPARK_LINK=net)" % d)
    if cfg["ip"] != "10.0.2.15" or cfg["gw"] != "10.0.2.2":
        die("QEMU user networking needs an image built with the default addresses")
    if cfg.get("fetch_dev_shift"):
        # TESTS ONLY (SPARK_FETCH_TEST_PORT_SHIFT): the image dials the fetch stand at port + N; fetch/fetchcheck.py listens there
        os.environ["FETCHCHECK_PORT_SHIFT"] = str(int(cfg["fetch_dev_shift"]))
    if o["accel"] == "tcg":
        os.environ.setdefault("QEMU_CPU", "qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave,+rdrand,+sse3,+ssse3,+sse4.1,+sse4.2")
    netdev = netdev % (port, cfg["fwd"], port + 1, cfg["port"], port + 3, int(cfg["fwd"]) + 1)
    if data_next:
        netdev += ",hostfwd=tcp:%s:%d-10.0.2.15:%d" % (bind, port + 1, int(cfg["fwd"]) + 1)
    if cfg.get("pub"):
        # docs/EDGE_CELLS.md: the edge PD's public port, for the edge client (SPARK_EDGE_ADDR)
        netdev += ",hostfwd=tcp:%s:%d-10.0.2.15:%s" % (bind, port + 4, cfg["pub"])
        os.environ["SPARK_EDGE_ADDR"] = "127.0.0.1:%d" % (port + 4)
    if cfg.get("pub_http"):
        netdev += ",hostfwd=tcp:%s:%d-10.0.2.15:%s" % (bind, port + 5, cfg["pub_http"])
        os.environ["SPARK_EDGE_HTTP_ADDR"] = "127.0.0.1:%d" % (port + 5)
    run = nlcheck.Run(d, mode, o["accel"], netdev, 10 ** 6, extra=nvme_disk(d))
    return run, cfg


def wait_listening(run, seconds):
    """The broker's status line reaches the serial console through the manager (it copies the status pages
    ten times a second)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if run.proc.poll() is not None:
            return False
        if "broker: listening on" in run.serial_text():
            return True
        time.sleep(0.2)
    return False


def tail(text, n=40):
    return "\n".join(text.splitlines()[-n:])


def mode_gw(d, o, gw_args, faults=False):
    gw = os.environ.get("SPARK_GW", os.path.join(ROOT, "target-e2e", "debug", "spark-gw"))
    if not os.access(gw, os.X_OK):
        die("no gateway binary %s (SPARK_GW=...)" % gw)
    key, gw_key, node_pub = (os.path.join(d, f) for f in ("link.key", "link-gw.key", "link-node.pub"))
    which = os.environ.get("NETCHECK_LINK", "auto")
    if which not in ("auto", "shared", "keys"):
        die("NETCHECK_LINK=%s: want auto, shared or keys" % which)
    have_keys = os.path.isfile(gw_key) and os.path.isfile(node_pub)
    # linkcheck makes its own connections with the shared key
    use_shared = os.path.isfile(key) and (which != "keys" or faults)
    use_keys = have_keys and which != "shared" and not faults
    if which == "keys" and not use_keys and not faults:
        die("NETCHECK_LINK=keys: %s and %s missing (build the image with SPARK_LINK_GW_PUB=test)" % (gw_key, node_pub))
    if not use_shared and not use_keys:
        die("%s missing (the image's link key)" % key)
    env = {k: v for k, v in os.environ.items() if k not in ("SPARK_LINK_KEY", "SPARK_LINK_STATIC", "SPARK_LINK_NODE_PUB")}
    if use_shared:
        env["SPARK_LINK_KEY"] = key
    if use_keys:
        env.update(SPARK_LINK_STATIC=gw_key, SPARK_LINK_NODE_PUB=node_pub)
    print("[netcheck] the gateway's link keys: %s" % " + ".join((["KK (link-gw.key, link-node.pub)"] if use_keys else []) + (["shared (link.key)"] if use_shared else [])))
    run, cfg = start(d, "faults" if faults else "gw", o)
    # start() puts the edge PD's addresses in the environment (SPARK_EDGE_ADDR, SPARK_EDGE_HTTP_ADDR): after `env`
    # was taken. Both: without the second, edgecheck's port-80 check said "not set: an image without pub_http".
    # The same for FETCHCHECK_PORT_SHIFT (a SPARK_FETCH_TEST_PORT_SHIFT image's fetch stand).
    for k in ("SPARK_EDGE_ADDR", "SPARK_EDGE_HTTP_ADDR", "FETCHCHECK_PORT_SHIFT"):
        if k in os.environ:
            env[k] = os.environ[k]
    # the edge client sizes its CPU-limit work by it (edge/cellcheck.py: 10^8 burn rounds fit `tight`'s 300 ms on KVM)
    env["NETCHECK_ACCEL"] = o["accel"]
    link = "link:127.0.0.1:%d" % o["port"]
    if faults:
        # the tool starts its own gateways; a short "dead" time keeps the silent-path check short
        env.setdefault("SPARK_LINK_DEAD_S", "20" if o["accel"] == "tcg" else "10")
        env.update(SPARK_LINKCHECK_SYSTEM="127.0.0.1:%d" % o["port"], SPARK_LINKCHECK_PROXY="127.0.0.1:%d" % (o["port"] + 2),
                   SPARK_LINK_CONSOLE=run.serial, SPARK_PROGRESS="1", SPARK_LINKCHECK_BROKER="1" if d.rstrip("/").endswith("test") else "0")
        cmd = [gw, "linkcheck"] + gw_args
    else:
        if o["accel"] == "tcg":
            env.setdefault("SPARK_LINK_DEAD_S", "120")
        cmd = [gw, "--cell", "remote", link] + gw_args
        # servecheck's stand steps read the guardian's heartbeat (its heap) from the console
        env.setdefault("SERVECHECK_SERIAL", run.serial)
        if os.path.isfile(os.path.join(d, "guardian.elf")):
            # the image has the guardian PD: the serving gateway (spark-serve's SPARK_CELL_DATA) opens the data link too
            env.setdefault("SPARK_CELL_DATA", "link:127.0.0.1:%d" % (o["port"] + 3))
    rc = 1
    try:
        if not wait_listening(run, 180):
            print("[netcheck] the broker never listened; console:\n" + tail(run.serial_text()))
            return 1
        print("[netcheck] system up after %.1f s (%s, cpu %s); gateway -> 127.0.0.1:%d"
              % (time.monotonic() - run.t0, run.accel, run.cpu, o["port"]), flush=True)
        # docs/IOMMU_GATE.md: both PDs that depend on it have looked for themselves before anything else
        gate = [l for l in run.serial_text().splitlines() if l.startswith(("cellmgr: IOMMU on: ", "netlog: IOMMU on: "))]
        if len(gate) != 2:
            print("[netcheck] the manager and netlog did not both report the IOMMU on; console:\n" + tail(run.serial_text()))
            return 1
        print("[netcheck] " + "; ".join(gate), flush=True)
        try:
            rc = subprocess.run(cmd, env=env, timeout=o["timeout"]).returncode
        except subprocess.TimeoutExpired:
            print("[netcheck] TIMEOUT after %d s" % o["timeout"])
            rc = 124
        if rc != 0:
            print("[netcheck] gateway exit %d; console:\n%s" % (rc, tail(run.serial_text())))
        else:
            lines = [l for l in run.serial_text().splitlines() if l.startswith(("broker:", "netlog:", "cellmgr:"))]
            shown = [l for l in lines if not l.startswith("netlog: +")] if faults else lines[-6:]
            print("[netcheck] console (%d status lines)%s:\n%s"
                  % (len(lines), ", without netlog's periodic ones" if faults else ", last", "\n".join(shown)))
    finally:
        run.close()
    return rc


def own_address():
    """This host's address on its default route (a UDP connect sends nothing): what another machine or container
    reaches the forwards at."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def mode_hold(d, o):
    """The node for a gateway that is NOT netcheck's child: servecheck --remote (B4, docs/HW_STAGE_B_SPLIT.md), from
    this host or another one, at a non-loopback address as on the server."""
    import signal
    bind = os.environ.get("NETCHECK_FWD_ADDR", "0.0.0.0")
    run, cfg = start(d, "hold", o, bind=bind, data_next=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    stop = os.path.join(run.work, "stop")
    if os.path.exists(stop):
        os.remove(stop)
    try:
        if not wait_listening(run, 180):
            print("[netcheck] the broker never listened; console:\n" + tail(run.serial_text()))
            return 1
        ip = own_address() if bind == "0.0.0.0" else bind
        port = o["port"]
        keys = []
        if os.path.isfile(os.path.join(d, "link.key")):
            keys.append("SPARK_LINK_KEY=%s" % os.path.join(d, "link.key"))
        if os.path.isfile(os.path.join(d, "link-gw.key")) and os.path.isfile(os.path.join(d, "link-node.pub")):
            keys.append("SPARK_LINK_STATIC=%s SPARK_LINK_NODE_PUB=%s" % (os.path.join(d, "link-gw.key"), os.path.join(d, "link-node.pub")))
        env = "SERVECHECK_NODE=%s:%d SERVECHECK_DATA=%s:%d%s SERVECHECK_SERIAL=%s %s" % (
            ip, port, ip, port + 1, " SERVECHECK_EDGE=%s:%d" % (ip, port + 4) if cfg.get("pub") else " SERVECHECK_EDGE=none",
            run.serial, " ".join(keys))
        with open(os.path.join(run.work, "node.env"), "w") as f:
            f.write(env + "\n")
        print("[netcheck] NODE UP after %.1f s (%s): link %s:%d, data link %s:%d, entry %s, console %s; forwards on %s"
              % (time.monotonic() - run.t0, run.accel, ip, port, ip, port + 1,
                 "%s:%d" % (ip, port + 4) if cfg.get("pub") else "none", run.serial, bind), flush=True)
        print("[netcheck] for servecheck --remote (also in %s): %s" % (os.path.join(run.work, "node.env"), env), flush=True)
        print("[netcheck] held for %d s at most; stop: touch %s (or SIGTERM)" % (o["timeout"], stop), flush=True)
        end = time.monotonic() + o["timeout"]
        while time.monotonic() < end and not os.path.exists(stop):
            if run.proc.poll() is not None:
                print("[netcheck] QEMU ended while held; console:\n" + tail(run.serial_text()))
                return 1
            time.sleep(1)
        print("[netcheck] HOLD DONE (%s)" % ("stop file" if os.path.exists(stop) else "timeout"))
        return 0
    finally:
        run.close()


def mode_gate(d, o):
    """The image on a machine whose kernel runs without an IOMMU (see the module text)."""
    devkey = o["expect"] == "devkey"
    if d.rstrip("/").endswith("-noiommu-ok") != devkey:
        die("--expect %s needs %s" % (o["expect"], "an image built with SPARK_ALLOW_NO_IOMMU=1" if devkey else "a default (strict) image"))
    run, _ = start(d, "noiommu", o)
    try:
        # the manager's verdict is among its first lines; then give the rest of the system time to show what it does
        want = "cellmgr: built with SPARK_ALLOW_NO_IOMMU=1" if devkey else "cellmgr: NOT STARTING"
        end = time.monotonic() + 120
        while time.monotonic() < end and want not in run.serial_text() and run.proc.poll() is None:
            time.sleep(0.2)
        if devkey:
            wait_listening(run, 60)
        else:
            time.sleep(15 if o["accel"] == "tcg" else 8)
        s = run.serial_text()
        listening = "broker: listening on" in s
        checks = [
            ("the manager said that the IOMMU is off", "cellmgr: IOMMU IS OFF" in s),
            ("netlog said so too and did not start the NIC", "netlog: IOMMU IS OFF" in s and "netlog: the NIC is NOT started" in s
             and "netlog: MAC " not in s),
        ]
        if devkey:
            checks += [("the manager said it starts anyway: built with the development key", want in s and "cellmgr: NOT STARTING" not in s),
                       ("the rest of the system came up (the broker listens; no packet can reach it)", listening)]
        else:
            checks += [("the manager said it does not start", want in s),
                       ("it did not: the broker never got to listen, no cell system for a gateway", not listening),
                       ("the machine is still up, the console still pumped (QEMU did not end)", run.proc.poll() is None)]
        ok = all(c[1] for c in checks)
        for what, good in checks:
            print("  %s %s" % ("ok  " if good else "FAIL", what))
        print("\n".join("  | " + l for l in s.splitlines() if l.startswith(("cellmgr:", "netlog:", "broker:")) and not l.startswith("netlog: +")))
        print("GATECHECK %s (%s, machine: %s): %s  [%d/%d checks, logs %s]"
              % (o["expect"], run.accel, run.iommu, "PASS" if ok else "FAIL", sum(1 for c in checks if c[1]), len(checks), run.work))
        return 0 if ok else 1
    finally:
        run.close()


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] not in ("gw", "faults", "gate", "hold"):
        sys.stderr.write(__doc__)
        sys.exit(2)
    mode, d = a[0], os.path.abspath(a[1])
    rest, extra = a[2:], []
    if "--" in rest:
        i = rest.index("--")
        rest, extra = rest[:i], rest[i + 1:]
    o = {"accel": os.environ.get("QEMU_ACCEL", "tcg"), "port": 41500, "timeout": 2400, "expect": "refuse"}
    it = iter(rest)
    for x in it:
        if x == "--accel":
            o["accel"] = next(it)
        elif x == "--port":
            o["port"] = int(next(it))
        elif x == "--timeout":
            o["timeout"] = int(next(it))
        elif x == "--expect" and mode == "gate":
            o["expect"] = next(it)
        else:
            die("unknown option %s" % x)
    if o["accel"] not in ("tcg", "kvm") or o["expect"] not in ("refuse", "devkey"):
        die("--accel tcg|kvm, --expect refuse|devkey")
    lock = qemu_lock()
    try:
        if mode == "gate":
            sys.exit(mode_gate(d, o))
        if mode == "hold":
            sys.exit(mode_hold(d, o))
        sys.exit(mode_gw(d, o, extra, faults=(mode == "faults")))
    finally:
        if lock:
            lock.close()


if __name__ == "__main__":
    main()
