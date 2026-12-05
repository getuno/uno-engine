#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Foundation (Uno Foundation, M1 §13): the NVMe stand on seL4/Microkit for x86_64 (QEMU q35 today, the Intel
# node later). One system: the sDDF NVMe driver PD, blk_virt, our test client, the pc99 serial driver and
# virtualiser, the HPET timer driver. Built on the pinned sDDF (Makefile: FND_SDDF_REV) with sdfgen 0.35.
#
# sdfgen 0.35 cannot express two things this stand needs, so they are added to the rendered XML:
#   1. the IO address space of the NVMe under VT-d (`<io_address_space>`, Microkit 2.3.1): identity-mapped
#      (iova = paddr) over exactly the memory the device may reach by DMA - its queues, identify buffers,
#      PRP lists and the blk data regions. Nothing else. Without it every DMA of the device faults
#      (and without an IOMMU nothing confines the device at all);
#   2. the IOMMU status record of the patched SDK (`prefill_bootinfo="x86_iommu_status"`), read by the
#      driver before it touches the device (patch 0002; needs the SDK of cells/scripts/make-sdk.sh).
#
# Device addresses are parameters (--bdf, --bar0, --irq-pin): QEMU q35 puts the NVMe at 00:04.0 with
# BAR0 0xfebd4000 and INTx on IOAPIC pin 10 (`-device nvme,addr=0x4.0`); on hardware they come from lspci.
#
# --fragment (docs/DATA_LINK.md §5.2, stage 2): not the stand but the piece of the Spark cell system that gives
# its guardian PD a disk - the blk subsystem (NVMe driver, blk_virt, the HPET timer driver) and the Storage PD,
# no serial, no test client. The rendered system is taken apart into fragment.xml (memory regions, the IO
# address space, the guardian's two fnd-log ring maps, the PDs, the channels) that cell-system/gen_system.py
# `blk=DIR` splices into its own system; the config sections are written as for the stand (nvme.mk `fragment`).
# The guardian PD itself, its heap and the broker's rings are gen_system.py's; here it is only the other end
# of the rings and of channel 7. Priorities then sit in gen_system.py's ladder (see `build`).
import argparse
import re
import struct

from sdfgen import SystemDescription, Sddf

PD = SystemDescription.ProtectionDomain
MR = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel

# The driver's own DMA regions at the physical addresses nvme.h knows (upstream layout), mapped uncached.
# Patch 0001 makes the driver read these from its config instead of nvme.h; the values stay the same.
DRIVER_DMA = [
    ("nvme_admin_sq", 0x5EDF0000, 0x20100000, 0x1000),
    ("nvme_admin_cq", 0x5EDF1000, 0x20101000, 0x1000),
    ("nvme_io_sq", 0x5EDF2000, 0x20102000, 0x1000),
    ("nvme_io_cq", 0x5EDF3000, 0x20103000, 0x1000),
    ("nvme_identify", 0x5EDF4000, 0x20104000, 0x2000),
    ("nvme_prp_list", 0x5F800000, 0x20200000, 0x80000),
]
BAR0_VADDR = 0x20000000
IOMMU_STATUS_VADDR = 0x20300000
ECAM_VADDR = 0x20400000  # FND_NVME_ECAM_VADDR in fnd_config.h (patch 0009): the function's PCI config page with --pci-ecam
NVME_IRQ_CHANNEL = 17  # NVME_IRQ in nvme.h


def parse_bdf(s):
    m = re.fullmatch(r"([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])", s)
    if not m:
        raise SystemExit("--bdf must look like 00:04.0")
    return s.lower()


# One fnd-log ring (power of two, >= 4 KiB; a frame is at most half of it). 4 MiB so a frame of
# 2 MiB carries one batch of the journal's largest record (the M1_SPEC mirror slot of 513 blocks, ~2 MiB), so a
# KV value of 1 MiB is one Append, one replayed Batch and one ReadBatch (the copy's catch-up). Was 1 MiB (a batch
# <= ~512 KiB). Shared memory of the two PDs, once per node, not per cell.
FND_RING_SIZE = 0x400000
FND_RING_MR = FND_RING_SIZE + 0x1000  # the region: 64-byte header + the ring; both PDs take ring = region - 4 KiB
# Where both PDs map the two rings: 4 MiB + 4 KiB each, clear of each other and below the diagnostics pages at
# 0x4300_0000 (cell-system/gen_system.py gd_diag / st_diag).
FND_DOWN_VADDR = 0x4200_0000
FND_UP_VADDR = 0x4280_0000
assert FND_DOWN_VADDR + FND_RING_MR <= FND_UP_VADDR and FND_UP_VADDR + FND_RING_MR <= 0x4300_0000


def build(args):
    sdf = SystemDescription(SystemDescription.Arch.X86_64, args.paddr_top)
    sddf = Sddf(args.sddf)
    if args.fragment:
        # the cell-system fragment is always the Storage PD with the Rust guardian at the other end
        args.storage, args.guardian = True, "rust"
        if args.deadman:
            raise SystemExit("--fragment: the cell system has its own watchdog, no --deadman")

    # Priorities. The stand: drivers on top, the client/guardian at the bottom. The fragment: the slot of
    # cell-system/gen_system.py between its broker (190) above and its guardian (180) below - the Storage PD
    # above the guardian it serves, the drivers above the Storage PD (sdfgen insists on driver > virtualiser >
    # client), and the whole blk subsystem BELOW the broker: sDDF's blk_virt waits for the driver's "ready"
    # flag in a busy loop at its start, so a driver that refuses to start (wrong BAR0, no device, a dead
    # disk) would otherwise spin above the broker for ever and the gateway's links would never come up
    # (HW_ACCEPT §9 item 14, seen live on the QEMU stand 30.10). Below the broker the spin starves only the
    # Storage PD, the guardian and the cells - what cannot work without the disk anyway - and the broker
    # keeps the invocation link; the data link stays down and the gateway reports it. Only the timer
    # (shared with the broker's tick) stays above, at 199. netlog (253) and the watchdog above everything.
    if args.fragment:
        prio = dict(timer=199, blk_driver=188, blk_virt=187, storage=185, guardian=180)
    else:
        prio = dict(timer=201, blk_driver=200, blk_virt=199, storage=2, guardian=1)

    if not args.fragment:
        serial_driver = PD("serial_driver", "serial_driver.elf", priority=200)
        serial_virt_tx = PD("serial_virt_tx", "serial_virt_tx.elf", priority=199)
        serial_system = Sddf.Serial(sdf, None, serial_driver, serial_virt_tx, enable_color=False)
        serial_driver.add_ioport(SystemDescription.IoPort(args.com, 8, 0))  # the pc99 driver is built for the same port

    # Upstream names (blk_driver, blk_virt, client, timer_driver): sdfgen names the config files after them.
    blk_driver = PD("blk_driver", "blk_driver.elf", priority=prio["blk_driver"], stack_size=0x2000)
    blk_virt = PD("blk_virt", "blk_virt.elf", priority=prio["blk_virt"], stack_size=0x2000)
    client = PD("client", "client.elf", priority=1)

    timer_driver = PD("timer_driver", "timer_driver.elf", priority=prio["timer"])
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    timer_system.add_client(blk_driver)
    # The sDDF tsc_hpet driver programs the HPET for legacy replacement routing (comparator 0 -> IOAPIC pin 2,
    # edge, active high), not FSB/MSI; the upstream blk example gives it an MSI IRQ and so never gets a
    # timer interrupt under QEMU (the NVMe start-up happens not to need one there). Pin 2 it is.
    Ioapic = SystemDescription.IrqIoapic
    timer_driver.add_irq(Ioapic(ioapic_id=0, pin=2, vector=0, trigger=Ioapic.Trigger.EDGE,
                                polarity=Ioapic.Polarity.ACTIVEHIGH, id=0))
    hpet = MR(sdf, "hpet_regs", 0x1000, paddr=0xFED00000)
    sdf.add_mr(hpet)
    timer_driver.add_map(Map(hpet, 0x5000_0000, "rw", cached=False))

    blk_system = Sddf.Blk(sdf, None, blk_driver, blk_virt)
    if args.storage:
        # The Storage PD (crates/uno-storage-pd-microkit, Rust) is the one blk client; the Guardian-side test PD
        # (fnd_guardian_test.c) drives it over the two fnd-log rings. GLUE.md of the crate describes the contract.
        storage = PD("storage", "storage.elf", priority=prio["storage"], stack_size=0x10000)
        if args.guardian == "rust":
            # the Guardian PD's core (crates/uno-guardian-pd, Rust): uno-guardian-core's store over fnd-log
            guardian = PD("guardian", "guardian.elf", priority=prio["guardian"], stack_size=0x10000)
            if not args.fragment:  # in the cell system the guardian's heap (gd_heap) is gen_system.py's
                gheap = MR(sdf, "guardian_heap", args.guardian_heap_mib << 20)
                sdf.add_mr(gheap)
                guardian.add_map(Map(gheap, 0x6000_0000, "rw", setvar_vaddr="heap_base", setvar_size="heap_size"))  # below the rings at 0x4200_0000 only 16 MiB would fit
        else:
            guardian = PD("guardian", "fnd_guardian_test.elf", priority=1, stack_size=0x8000)
        blk_system.add_client(storage, partition=args.partition)
        heap = MR(sdf, "storage_heap", args.storage_heap_mib << 20)  # the allocator of the Rust PD: checkpoints and the replay are streamed, a few MiB whatever the snapshot
        sdf.add_mr(heap)
        storage.add_map(Map(heap, 0x8000_0000, "rw", setvar_vaddr="heap_base", setvar_size="heap_size"))
        # (the cell system's guardian keeps 0x4000_0000.. for the broker's rings, 0x4100_0000 for the TSC and
        # 0x6000_0000 for its heap - gen_system.py - clear of these two at 0x4200_0000 / 0x4280_0000)
        down = MR(sdf, "fnd_down", FND_RING_MR)   # Guardian -> Storage
        up = MR(sdf, "fnd_up", FND_RING_MR)       # Storage -> Guardian
        sdf.add_mr(down)
        sdf.add_mr(up)
        storage.add_map(Map(down, FND_DOWN_VADDR, "rw", setvar_vaddr="fnd_down_base", setvar_size="fnd_ring_size"))
        storage.add_map(Map(up, FND_UP_VADDR, "rw", setvar_vaddr="fnd_up_base"))
        guardian.add_map(Map(down, FND_DOWN_VADDR, "rw", setvar_vaddr="fnd_down_base", setvar_size="fnd_ring_size"))
        guardian.add_map(Map(up, FND_UP_VADDR, "rw", setvar_vaddr="fnd_up_base"))
        # FND_GUARDIAN_CH in the Rust crate, FND_STORAGE_CH in fnd_guardian_test.c: both 7
        sdf.add_channel(Channel(storage, guardian, a_id=7, b_id=7))
        if args.guardian != "rust":
            serial_system.add_client(guardian)  # the C test PD prints through sDDF serial; the Rust one through dbg_puts
        client = None
    else:
        blk_system.add_client(client, partition=args.partition)

    for name, paddr, vaddr, size in DRIVER_DMA:
        mr = MR(sdf, name, size, paddr=paddr)
        sdf.add_mr(mr)
        blk_driver.add_map(Map(mr, vaddr, "rw", cached=False))
    bar0 = MR(sdf, "nvme_bar0", 0x4000, paddr=args.bar0)
    sdf.add_mr(bar0)
    blk_driver.add_map(Map(bar0, BAR0_VADDR, "rw", cached=False))
    bus, dev, func = int(args.bdf[0:2], 16), int(args.bdf[3:5], 16), int(args.bdf[6], 16)
    if args.irq == "msix":
        # one MSI handler: the driver points MSI-X entry 0 at CPU vector 0x30 + msix_vector (patch 0004)
        blk_driver.add_irq(SystemDescription.IrqMsi(pci_bus=bus, pci_device=dev, pci_func=func,
                                                    vector=args.msix_vector, handle=0, id=NVME_IRQ_CHANNEL))
    else:
        blk_driver.add_irq(SystemDescription.IrqIoapic(ioapic_id=0, pin=args.irq_pin, vector=1, id=NVME_IRQ_CHANNEL))
    if args.pci_ecam is None:
        # PCI configuration space through the two legacy ports (q35 has ECAM too; the driver uses the ports)
        blk_driver.add_ioport(SystemDescription.IoPort(0xCF8, 4, 1))
        blk_driver.add_ioport(SystemDescription.IoPort(0xCFC, 4, 2))
    else:
        # ... or the function's one ECAM page (patch 0009): the cell system's netlog PD owns the reset port 0xcf9
        # inside [0xcf8, 0xcfc) and seL4 I/O port capabilities cannot overlap. No bus scan over one page.
        ecam = MR(sdf, "nvme_ecam", 0x1000, paddr=args.pci_ecam + (bus << 20 | dev << 15 | func << 12))
        sdf.add_mr(ecam)
        blk_driver.add_map(Map(ecam, ECAM_VADDR, "rw", cached=False))

    if args.fragment:
        pds = [blk_driver, blk_virt, storage, guardian, timer_driver]
    elif client is not None:
        serial_system.add_client(client)
        pds = [serial_driver, serial_virt_tx, blk_driver, blk_virt, client, timer_driver]
    else:
        pds = [serial_driver, serial_virt_tx, blk_driver, blk_virt, storage, guardian, timer_driver]
    if args.deadman:
        # the dead-man PD (fnd_watchdog.c): one timeout, then a reset through the i8042 (port 0x64, 0xFE):
        # the PCI reset register 0xCF9 would overlap the driver's PCI config ports [0xCF8,0xCFC) and seL4 wants
        # disjoint I/O port ranges; above everything
        # below the timer and serial drivers/virtualisers it uses (sdfgen insists), above everything else
        watchdog = PD("fnd_watchdog", "fnd_watchdog.elf", priority=198)
        timer_system.add_client(watchdog)
        serial_system.add_client(watchdog)
        watchdog.add_ioport(SystemDescription.IoPort(0x64, 1, 0))
        pds.append(watchdog)
    for pd in pds:
        sdf.add_pd(pd)

    assert blk_system.connect()
    assert blk_system.serialise_config(args.output)
    if not args.fragment:
        assert serial_system.connect()
        assert serial_system.serialise_config(args.output)
    assert timer_system.connect()
    assert timer_system.serialise_config(args.output)

    xml = sdf.render()
    if args.iommu:
        xml = add_io_address_space(xml, args.bdf, args.domain)
    if args.iommu_status:
        xml = add_iommu_status(xml, args.iommu_status_mr)
    with open(f"{args.output}/{args.sdf}", "w") as f:
        f.write(xml)
    if args.fragment:
        write_fragment(xml, f"{args.output}/fragment.xml", args)
    write_driver_config(f"{args.output}/fnd_nvme_config.data", args)
    write_virt_config(f"{args.output}/fnd_virt_config.data", args)
    if args.storage:
        write_storage_config(f"{args.output}/fnd_storage_config.data", args)


def write_storage_config(path, args):
    """The Storage PD's .fnd_storage_config section (crates/uno-storage-pd-microkit: StorageConfig, 48 bytes):
    the journal's geometry on a blank partition, the checkpoint policy, the snapshot frame, and whether a blank
    partition may be formatted at all. These are the system's parameters (M1_SPEC §13), not the PD's code."""
    if args.seg_blocks < 2 * args.mirror_blocks + 2:
        raise SystemExit(f"error: --seg-blocks {args.seg_blocks} must hold at least two mirror slots of --mirror-blocks {args.mirror_blocks}")
    blob = struct.pack("<12sIIIQQB7x", b"FNDSTORCFG01", args.seg_blocks, args.mirror_blocks, args.snap_chunk_kib << 10,
                       args.ckpt_mib << 20, args.ckpt_batches, 1 if args.format_blank else 0)
    assert len(blob) == 48
    with open(path, "wb") as f:
        f.write(blob)


def write_virt_config(path, args):
    """blk_virt's .fnd_virt_config section (patches/0007; layout: blk/components/fnd_virt_config.h, 300 bytes):
    the client's partition by GPT name; an empty name keeps the index of --partition."""
    name = args.partition_name.encode("ascii")
    if len(name) > 36:
        raise SystemExit("error: --partition-name is longer than 36 characters (GPT limit)")
    names = [name] + [b""] * 7  # one client here (fnd_virt_config.h: FND_VIRT_MAX_NAMES 8)
    blob = struct.pack("<12s", b"FNDVIRTCFG01") + b"".join(struct.pack("<36s", n) for n in names)
    assert len(blob) == 300
    with open(path, "wb") as f:
        f.write(blob)


def write_driver_config(path, args):
    """The driver's .fnd_nvme_config section (patches/0001, 0004; layout: drivers/blk/nvme/fnd_config.h, 232 bytes)."""
    bus, dev, func = int(args.bdf[0:2], 16), int(args.bdf[3:5], 16), int(args.bdf[6], 16)
    def region(vaddr, paddr, size):
        return struct.pack("<QQQ", vaddr, paddr, size)
    flags = (1 if args.allow_no_iommu else 0) | (2 if args.fault_flush else 0) | (4 if args.fault_flush_all else 0)
    if args.pci_ecam is not None:
        flags |= 8  # FND_NVME_PCI_ECAM: config space is the ECAM page at ECAM_VADDR; a scan over one page is no scan
    blob = struct.pack("<12s4B", b"FNDNVMECFG02", bus, dev, func, 1 if args.pci_scan and args.pci_ecam is None else 0)
    blob += region(BAR0_VADDR, args.bar0, 0x4000)
    for _, paddr, vaddr, size in DRIVER_DMA:
        blob += region(vaddr, paddr, size)
    blob += region(0, 0, 0)  # MSI-X table BAR other than BAR0: none on QEMU (table at BAR0 + 0x2000)
    blob += struct.pack("<QIII4B", IOMMU_STATUS_VADDR if args.iommu_status else 0, NVME_IRQ_CHANNEL,
                        args.timeout_ms, flags, 1 if args.irq == "msix" else 0, args.msix_vector, 0, 0)
    assert len(blob) == 232, len(blob)
    with open(path, "wb") as f:
        f.write(blob)


def dma_region_names(xml):
    """Every memory region the NVMe may be asked to read or write: the driver's queues/buffers and the blk
    data regions (the virtualiser hands the driver physical addresses inside the clients' data regions)."""
    mrs = dict(re.findall(r'<memory_region name="([^"]+)" size="0x[0-9a-fA-F]+" phys_addr="(0x[0-9a-fA-F]+)"', xml))
    names = [n for n, _, _, _ in DRIVER_DMA]
    names += sorted(n for n in mrs if n.startswith("blk_") and n.endswith("_data"))
    missing = [n for n in names if n not in mrs]
    if missing:
        raise SystemExit("DMA regions without a fixed physical address (cannot identity-map them): %s" % missing)
    return [(n, mrs[n]) for n in names]


def add_io_address_space(xml, bdf, domain):
    lines = [
        "    <!-- Foundation: the only memory the NVMe can reach by DMA, identity-mapped (iova = paddr) so the",
        "         driver programs physical addresses as upstream does. Without this element every DMA of the",
        "         device faults under VT-d; without VT-d nothing confines the device (docs/IOMMU_GATE.md). -->",
        '    <io_address_space name="fnd_nvme" peripheral_id="%s" domain_id="%d">' % (bdf, domain),
    ]
    for name, paddr in dma_region_names(xml):
        lines.append('        <iomap mr="%s" iovaddr="%s" perms="rw" />' % (name, paddr))
    lines.append("    </io_address_space>")
    return xml.replace("    <protection_domain", "\n".join(lines) + "\n    <protection_domain", 1)


def add_iommu_status(xml, mr_name=None):
    """The driver's read-only map of the kernel's IOMMU status record: its own region `nvme_iommu` on the stand,
    or (--iommu-status-mr) a region the surrounding system already has - the cell system's `nl_iommu`."""
    if mr_name is None:
        mr_name = "nvme_iommu"
        mr = '    <memory_region name="nvme_iommu" prefill_bootinfo="x86_iommu_status" />\n'
        xml = xml.replace("    <protection_domain", mr + "    <protection_domain", 1)
    m = '        <map mr="%s" vaddr="%#x" perms="r" />\n' % (mr_name, IOMMU_STATUS_VADDR)
    marker = '        <program_image path="blk_driver.elf" />\n'
    assert marker in xml
    return xml.replace(marker, marker + m, 1)


def write_fragment(xml, path, args):
    """The rendered system taken apart for cell-system/gen_system.py (`blk=DIR`, docs/DATA_LINK.md §5.2): the
    memory regions (DMA buffers and the blk/timer shared regions, every one with the fixed physical address the
    IO address space needs), the IO address space, the guardian's two ring maps (its PD element itself is
    gen_system.py's), the PDs and the channels. Element by element, verbatim: what sdfgen rendered is what the
    cell system gets, and the config sections (.data) match it."""
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    frag = ET.Element("fragment", source="foundation/nvme/meta.py --fragment", bdf=args.bdf, domain=str(args.domain),
                      partition_name=args.partition_name, paddr_top="%#x" % args.paddr_top)
    mrs = ET.SubElement(frag, "memory_regions")
    for e in root.findall("memory_region"):
        mrs.append(e)
    ios = ET.SubElement(frag, "io_address_spaces")
    for e in root.findall("io_address_space"):
        ios.append(e)
    gmaps = ET.SubElement(frag, "guardian_maps")
    pds = ET.SubElement(frag, "protection_domains")
    for pd in root.findall("protection_domain"):
        if pd.get("name") == "guardian":
            for m in pd.findall("map"):
                gmaps.append(m)
        else:
            pds.append(pd)
    chs = ET.SubElement(frag, "channels")
    for e in root.findall("channel"):
        chs.append(e)
    names = sorted(pd.get("name") for pd in pds)
    assert names == ["blk_driver", "blk_virt", "storage", "timer_driver"], names
    assert sorted(m.get("mr") for m in gmaps) == ["fnd_down", "fnd_up"], [m.get("mr") for m in gmaps]
    ET.indent(frag, space="    ")
    with open(path, "wb") as f:
        f.write(b"<?xml version='1.0' encoding='utf-8'?>\n")
        f.write(b"<!-- the blk subsystem + Storage PD fragment of the Spark cell system (meta.py, fragment mode); generated, do not edit -->\n")
        f.write(ET.tostring(frag))
        f.write(b"\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--fragment", action="store_true", default=False,
                   help="not the stand: the blk subsystem + Storage PD fragment of the Spark cell system (fragment.xml for "
                        "cell-system/gen_system.py blk=DIR); implies --storage --guardian rust, no serial PDs, no client")
    p.add_argument("--iommu-status-mr", default=None,
                   help="with --iommu-status: map this existing region (the cell system's nl_iommu) instead of adding nvme_iommu")
    p.add_argument("--paddr-top", type=lambda s: int(s, 0), default=0x70000000,
                   help="sdfgen's top of physical memory for the fixed-address DMA regions (the stand's 2 GiB QEMU: 0x70000000)")
    p.add_argument("--sddf", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--sdf", required=True)
    p.add_argument("--partition", type=int, default=0, help="GPT partition index the client gets (when no --partition-name)")
    p.add_argument("--storage", action="store_true", default=False,
                   help="the Storage PD (Rust) + the Guardian test PD instead of client.c (make FND_STORAGE=1)")
    p.add_argument("--guardian", choices=["c", "rust"], default="c",
                   help="with --storage: the Guardian side — the C test PD (fnd_guardian_test.c) or the Rust Guardian PD (crates/uno-guardian-pd)")
    p.add_argument("--storage-heap-mib", type=int, default=64,
                   help="heap of the Storage PD, MiB (checkpoints and the replay are streamed: it does not grow with the snapshot)")
    p.add_argument("--guardian-heap-mib", type=int, default=64,
                   help="heap of the Rust Guardian PD, MiB (the view grows with history: ~0.7 KiB per 4-row commit on the stand)")
    p.add_argument("--seg-blocks", type=int, default=64, help="Storage PD: segment size in 4 KiB blocks on a blank partition (16384 = 64 MiB)")
    p.add_argument("--mirror-blocks", type=int, default=16, help="Storage PD: tail-mirror slot in blocks (caps one write batch)")
    p.add_argument("--ckpt-mib", type=int, default=4, help="Storage PD: ask for a checkpoint after this many MiB since the last")
    p.add_argument("--ckpt-batches", type=int, default=10000, help="Storage PD: ... or after this many batches")
    p.add_argument("--snap-chunk-kib", type=int, default=64, help="Storage PD: largest SnapData frame, KiB")
    p.add_argument("--no-format-blank", dest="format_blank", action="store_false", default=True,
                   help="Storage PD: never format a blank partition (a production image: an unformatted disk is a failed journal)")
    p.add_argument("--partition-name", default="uno-fnd",
                   help="GPT partition name the client gets (patch 0007; '' = the index of --partition)")
    p.add_argument("--com", type=lambda s: int(s, 0), default=0x3F8, help="I/O port of the console UART (0x3f8 COM1, 0x2f8 COM2)")
    p.add_argument("--deadman", type=int, default=0, help="seconds until the dead-man PD resets the machine (0 = no such PD)")
    p.add_argument("--bdf", type=parse_bdf, default="00:04.0", help="PCI address of the NVMe")
    p.add_argument("--bar0", type=lambda s: int(s, 0), default=0xFEBD4000, help="BAR0 of the NVMe (16 KiB)")
    p.add_argument("--pci-ecam", type=lambda s: int(s, 0), default=None,
                   help="base of the PCI MMCONFIG area (ACPI MCFG; q35: 0xb0000000): the driver reads its config space from its"
                        " ECAM page instead of ports 0xcf8/0xcfc (needed next to netlog, which owns the reset port 0xcf9)")
    p.add_argument("--irq-pin", type=int, default=10, help="IOAPIC pin of the NVMe's INTx (--irq intx)")
    p.add_argument("--irq", choices=["msix", "intx"], default="msix", help="how the controller interrupts")
    p.add_argument("--msix-vector", type=int, default=21,
                   help="seL4 user interrupt number of the MSI handler (CPU vector 0x30 + it); unique in the system")
    p.add_argument("--iommu", dest="iommu", action="store_true", default=True)
    p.add_argument("--no-iommu", dest="iommu", action="store_false",
                   help="no IO address space: the device DMAs to physical memory unconfined (development only)")
    p.add_argument("--domain", type=int, default=1, help="VT-d domain id of the NVMe's IO address space")
    p.add_argument("--iommu-status", action="store_true", default=False,
                   help="map the initialiser's IOMMU status record into the driver (patched SDK + patch 0002)")
    p.add_argument("--allow-no-iommu", action="store_true", default=False,
                   help="DEVELOPMENT ONLY: the driver starts although nothing confines the device's DMA")
    p.add_argument("--pci-scan", dest="pci_scan", action="store_true", default=True)
    p.add_argument("--no-pci-scan", dest="pci_scan", action="store_false",
                   help="trust --bdf without looking for the controller by class code")
    p.add_argument("--timeout-ms", type=int, default=5000, help="deadline of every NVMe command (0 = none)")
    p.add_argument("--fault-flush", action="store_true", default=False,
                   help="TEST ONLY: the driver never rings the doorbell for the first FLUSH, so that the timeout path runs")
    p.add_argument("--fault-flush-all", action="store_true", default=False,
                   help="TEST ONLY: the driver drops every FLUSH (patch 0008): a FLUSH storm runs the controller into the fast-fail")
    build(p.parse_args())
