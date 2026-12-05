# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm wdog: the numbers and the 40-byte .wdog_config (wdog/wdog_config.h) without sdfgen, and the PD as plain
# Microkit XML for systems that print their description (Spark's cell-system/gen_system.py). docs/DEMO_NODE_WATCHDOG.md §2.
#
#   python3 -I wdog/wdog_cfg.py --client cellmgr --client-id 56 --tco-base 0x460 --rcba 0xfed1c000 \
#       --no-cmos --no-cfg-ioport --out DIR
# writes DIR/wdog_fragment.xml (memory region, PD, channel) and DIR/wdog_config.data, which goes into the ELF:
#   objcopy --update-section .wdog_config=DIR/wdog_config.data wdog.elf
import argparse
import os
import struct

WDOG_CFG_MAGIC = 0x47445775
WDOG_CFG_VERSION = 1
IOPORT_NONE = 0xFF

# QEMU q35 + OVMF: PMBASE 0x600 -> TCO 0x660. The demo node (C610): PMBASE 0x400 -> TCO 0x460. RCBA 0xfed1c000 on both.
QEMU_TCO_BASE = 0x660
NODE_TCO_BASE = 0x460
QEMU_RCBA = 0xFED1_C000

GCS_PAGE_VADDR = 0x6100_0000
CMOS_INDEX = 0x6C           # default only: builds pass hw/demo-node/cmos-index (docs/DEMO_NODE_BOOT.md §6)
BOOT_TIMEOUT_S = 300
ALIVE_TIMEOUT_S = 90
PRIORITY = 240

# I/O port ids inside the wdog PD: they share the PD's id space with its channels (the client's channel is wdog's id 0)
TCO_IOPORT_ID, SMI_IOPORT_ID, CFG_IOPORT_ID, CMOS_IOPORT_ID = 56, 57, 58, 59


def check(tco_base, rcba, cmos_index, boot_s, alive_s):
    assert tco_base % 0x80 == 0x60, "TCO base = PMBASE (128-byte aligned) + 0x60"
    assert rcba % 0x4000 == 0 and 0 < rcba < 1 << 32, "RCBA is 16 KiB aligned, below 4 GiB"
    assert 0x40 <= cmos_index <= 0x7F, "CMOS marker byte: lower bank 0x40..0x7f"
    assert 5 <= boot_s <= 1200 and 5 <= alive_s <= 1200


def pack_config(mgr_ch, tco_base, rcba, smi, cfg, cmos, cmos_index, boot_s, alive_s, gcs_vaddr):
    b = struct.pack("<IBBBBBBBBHHIIIIQ", WDOG_CFG_MAGIC, WDOG_CFG_VERSION, mgr_ch, TCO_IOPORT_ID,
                    SMI_IOPORT_ID if smi else IOPORT_NONE, CFG_IOPORT_ID if cfg else IOPORT_NONE,
                    CMOS_IOPORT_ID if cmos else IOPORT_NONE, cmos_index, 0, tco_base, 0, rcba, boot_s, alive_s,
                    0, gcs_vaddr)
    assert len(b) == 40, "wdog_config.h is 40 bytes"
    return b


def ioports(tco_base, smi, cfg_ioport, cmos):
    """(id, addr, size) of the PD's I/O ports. Microkit gives a port to one PD only."""
    p = [(TCO_IOPORT_ID, tco_base, 0x20)]
    if smi:
        p.append((SMI_IOPORT_ID, tco_base - 0x30, 4))     # SMI_EN = PMBASE + 0x30
    if cfg_ioport:
        p.append((CFG_IOPORT_ID, 0xCF8, 8))               # covers 0xCF9 (the fallback reset)
    if cmos:
        p.append((CMOS_IOPORT_ID, 0x70, 2))
    return p


def wdog_xml(client, client_id, wdog_id=0, tco_base=NODE_TCO_BASE, rcba=QEMU_RCBA, boot_s=BOOT_TIMEOUT_S,
             alive_s=ALIVE_TIMEOUT_S, cfg_ioport=True, cmos=True, cmos_index=CMOS_INDEX, smi=True,
             gcs_vaddr=GCS_PAGE_VADDR, priority=PRIORITY, name="wdog", elf="wdog.elf"):
    """The wdog PD for a hand-written system: returns (memory_region lines, protection_domain lines, channel lines,
    .wdog_config bytes). Lines carry no indentation. The client's priority must be below `priority` (a protected call
    goes up) and `client_id` free among the client's channel ids."""
    check(tco_base, rcba, cmos_index, boot_s, alive_s)
    assert 0 <= client_id < 63 and 0 <= wdog_id < 63 and wdog_id not in (TCO_IOPORT_ID, SMI_IOPORT_ID, CFG_IOPORT_ID, CMOS_IOPORT_ID)
    mr = ['<memory_region name="%s_rcba_gcs" size="0x1000" phys_addr="%#x" />' % (name, rcba + 0x3000)]
    pd = ['<protection_domain name="%s" priority="%d">' % (name, priority),
          '    <program_image path="%s" />' % elf,
          '    <map mr="%s_rcba_gcs" vaddr="%#x" perms="rw" cached="false" />' % (name, gcs_vaddr)]
    pd += ['    <ioport id="%d" addr="%#x" size="%d" />' % p for p in ioports(tco_base, smi, cfg_ioport, cmos)]
    pd.append('</protection_domain>')
    ch = ['<channel>',
          '    <end pd="%s" id="%d" pp="true" />' % (client, client_id),
          '    <end pd="%s" id="%d" />' % (name, wdog_id),
          '</channel>']
    cfg = pack_config(wdog_id, tco_base, rcba, smi, cfg_ioport, cmos, cmos_index, boot_s, alive_s, gcs_vaddr)
    return mr, pd, ch, cfg


def main():
    num = lambda s: int(s, 0)
    ap = argparse.ArgumentParser(description="the wdog PD as Microkit XML + its .wdog_config")
    ap.add_argument("--client", required=True, help="the PD that sends alive (e.g. cellmgr)")
    ap.add_argument("--client-id", type=int, required=True, help="a free channel id of the client")
    ap.add_argument("--tco-base", type=num, required=True, help="PMBASE + 0x60: 0x460 on the demo node, 0x660 on QEMU q35")
    ap.add_argument("--rcba", type=num, default=QEMU_RCBA)
    ap.add_argument("--boot-s", type=int, default=BOOT_TIMEOUT_S)
    ap.add_argument("--alive-s", type=int, default=ALIVE_TIMEOUT_S)
    ap.add_argument("--cmos-index", type=num, default=CMOS_INDEX)
    ap.add_argument("--no-cmos", action="store_true", help="another PD owns 0x70: no markers from wdog")
    ap.add_argument("--no-cfg-ioport", action="store_true", help="another PD owns 0xCF8..0xCFF (or 0xCF9): no PCI check")
    ap.add_argument("--priority", type=int, default=PRIORITY)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    mr, pd, ch, cfg = wdog_xml(a.client, a.client_id, tco_base=a.tco_base, rcba=a.rcba, boot_s=a.boot_s,
                               alive_s=a.alive_s, cfg_ioport=not a.no_cfg_ioport, cmos=not a.no_cmos,
                               cmos_index=a.cmos_index, priority=a.priority)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "wdog_config.data"), "wb") as f:
        f.write(cfg)
    with open(os.path.join(a.out, "wdog_fragment.xml"), "w") as f:
        f.write("<!-- uno-vmm wdog (docs/DEMO_NODE_WATCHDOG.md): splice into <system> -->\n")
        f.write("\n".join(mr + pd + ch) + "\n")


if __name__ == "__main__":
    main()
