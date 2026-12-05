# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm wdog: the chipset's hardware watchdog as a PD (wdog/wdog.c, docs/DEMO_NODE_WATCHDOG.md).
#
# add_wdog(sdf, wdog, client, ...) gives the PD `wdog` what it needs — the TCO ports, SMI_EN, the GCS page, and
# optionally the PCI configuration ports (check + 0xCF9) and the CMOS ports (GRUB markers) — connects it to its client
# by one channel (notify = alive, ppcall = command) and returns (bytes of .wdog_config, the client's channel id).
# Other systems (the manager, Spark's cell-system) import this module; the stand below is one user.
#
# Run as a program it builds the QEMU/demo-node stand: sDDF HPET timer driver, wdog, a manager stub that sends alive
# (its scenario comes from QEMU's fw_cfg; on hardware it just keeps sending) and `hog`, a PD above everything but the
# timer that spins forever when told to — a hung system.
import argparse
import struct

from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf

ProtectionDomain = SystemDescription.ProtectionDomain
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel
IoPort = SystemDescription.IoPort

from wdog_cfg import (ALIVE_TIMEOUT_S, BOOT_TIMEOUT_S, CMOS_INDEX, GCS_PAGE_VADDR, QEMU_RCBA, QEMU_TCO_BASE,
                      check, ioports, pack_config)


def add_wdog(sdf, wdog, client, tco_base=QEMU_TCO_BASE, rcba=QEMU_RCBA, boot_s=BOOT_TIMEOUT_S, alive_s=ALIVE_TIMEOUT_S,
             cfg_ioport=True, cmos=True, cmos_index=CMOS_INDEX, smi=True, gcs_vaddr=GCS_PAGE_VADDR, name="wdog"):
    """Map the TCO into `wdog`, connect it to `client`; returns (config bytes, the client's channel id).
    wdog's priority must be above the client's (a protected call goes up).
    cfg_ioport: wdog owns 0xCF8..0xCFF (Microkit gives a port to one PD: False if another PD has it).
    cmos: wdog owns 0x70..0x71 (False if an RTC reader has them: then no GRUB markers)."""
    check(tco_base, rcba, cmos_index, boot_s, alive_s)
    for pid, addr, size in ioports(tco_base, smi, cfg_ioport, cmos):
        wdog.add_ioport(IoPort(addr, size, pid))
    gcs = MemoryRegion(sdf, f"{name}_rcba_gcs", 0x1000, paddr=rcba + 0x3000)
    sdf.add_mr(gcs)
    wdog.add_map(Map(gcs, gcs_vaddr, "rw", cached=False))
    ch = Channel(client, wdog, pp_a=True)
    sdf.add_channel(ch)
    cfg = pack_config(ch.pd_b_id, tco_base, rcba, smi, cfg_ioport, cmos, cmos_index, boot_s, alive_s, gcs_vaddr)
    return cfg, ch.pd_a_id


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sddf", required=True)
    ap.add_argument("--board", required=True, choices=["x86_64_generic_vtx", "x86_64_generic_svm"])
    ap.add_argument("--output", required=True)
    ap.add_argument("--sdf", required=True)
    ap.add_argument("--tco-base", type=lambda s: int(s, 0), default=QEMU_TCO_BASE, help="PMBASE + 0x60 of the machine")
    ap.add_argument("--rcba", type=lambda s: int(s, 0), default=QEMU_RCBA)
    ap.add_argument("--boot-s", type=int, default=BOOT_TIMEOUT_S)
    ap.add_argument("--alive-s", type=int, default=ALIVE_TIMEOUT_S)
    ap.add_argument("--cmos-index", type=lambda s: int(s, 0), default=CMOS_INDEX)
    ap.add_argument("--cfg-ioport", default="own", choices=["own", "none"])
    ap.add_argument("--cmos", default="own", choices=["own", "none"])
    a = ap.parse_args()
    board = next(b for b in BOARDS if b.name == a.board)

    sdf = SystemDescription(board.arch, 0x5000_0000)
    Sddf(a.sddf)

    timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=254)
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    add_x86_hpet(sdf, timer_driver)
    sdf.add_pd(timer_driver)

    hog = ProtectionDomain("hog", "wdog_hog.elf", priority=250)
    wdog = ProtectionDomain("wdog", "wdog.elf", priority=240)
    stub = ProtectionDomain("mgr_stub", "wdog_stub.elf", priority=100)
    for pd in (hog, wdog, stub):
        sdf.add_pd(pd)
    timer_system.add_client(stub)
    cfg, stub_wdog_ch = add_wdog(sdf, wdog, stub, tco_base=a.tco_base, rcba=a.rcba, boot_s=a.boot_s, alive_s=a.alive_s,
                                 cfg_ioport=a.cfg_ioport == "own", cmos=a.cmos == "own",
                                 cmos_index=a.cmos_index)
    hog_ch = Channel(stub, hog)
    sdf.add_channel(hog_ch)
    stub.add_ioport(IoPort(0x510, 2, 60))  # QEMU fw_cfg: the scenario (absent on hardware: reads 0xff)
    with open(f"{a.output}/wdog_config.data", "wb") as f:
        f.write(cfg)
    # the stub's channels: wdog, hog (stand/stub_config.h)
    with open(f"{a.output}/wdog_stub_config.data", "wb") as f:
        f.write(struct.pack("<IBB2x", 0x42545375, stub_wdog_ch, hog_ch.pd_a_id))

    assert timer_system.connect()
    assert timer_system.serialise_config(a.output)
    with open(f"{a.output}/{a.sdf}", "w+") as f:
        f.write(sdf.render())


if __name__ == "__main__":
    main()
