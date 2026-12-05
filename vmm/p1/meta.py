# Copyright 2025, UNSW
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm V5a: libvmm examples/virtio_pci/meta.py (libvmm d2e3716) for the AMD SVM board
# x86_64_generic_svm. The system is the same as the x86 VMX one: a Linux VM in CLIENT_VMM with
# P1: virtio console/blk served by sDDF drivers (no network: P1 needs none, and the sDDF
# virtio-net addresses are those of -machine pc). Originally: console/blk/net served by sDDF drivers (pc99 UART, virtio-pci blk and net of QEMU),
# plus the HPET timer driver. Difference: on SVM the timer driver also delivers the guest's
# timeouts (SVM has no VMX preemption timer), so the VMM gets notified on the timer channel.
import argparse
from typing import Optional
from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf, DeviceTree, Vmm
from importlib.metadata import version

assert version("sdfgen").split(".")[1] == "35", "Unexpected sdfgen version"

X86_BOARDS = ("x86_64_generic_vtx", "x86_64_generic_svm")

ProtectionDomain = SystemDescription.ProtectionDomain
VirtualMachine = SystemDescription.VirtualMachine
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel
IrqIoapic = SystemDescription.IrqIoapic
IrqMsi = SystemDescription.IrqMsi


# @billn very hacky, resolve properly once PCI driver is merged in sDDF
# these need to match what the driver hardcoded
VIRTIO_NET_VQUEUES_PADDR = 0x7A00_0000
VIRTIO_BLK_VQUEUES_PADDR = 0x5FDF_0000
VIRTIO_BLK_DATA_PADDR = 0x5FFF_0000
# these need to match what QEMU sets up, check readme for more info
VIRTIO_NET_PCI_BAR_PADDR = 0xFEBF_8000
VIRTIO_NET_PCI_IRQ = 10
VIRTIO_BLK_PCI_BAR_PADDR = 0xFEBF_C000
VIRTIO_BLK_PCI_IRQ = 11


def x86_virtio_net(eth_driver):
    hw_net_rings = SystemDescription.MemoryRegion(
        sdf, "hw_net_rings", 0x10000, paddr=VIRTIO_NET_VQUEUES_PADDR
    )
    sdf.add_mr(hw_net_rings)
    hw_net_rings_map = SystemDescription.Map(hw_net_rings, 0x7000_0000, "rw", cached=False)
    eth_driver.add_map(hw_net_rings_map)

    virtio_net_regs = SystemDescription.MemoryRegion(
        sdf, "virtio_net_regs", 0x4000, paddr=VIRTIO_NET_PCI_BAR_PADDR
    )
    sdf.add_mr(virtio_net_regs)
    virtio_net_regs_map = SystemDescription.Map(
        virtio_net_regs, 0x6000_0000, "rw", cached=False
    )
    eth_driver.add_map(virtio_net_regs_map)

    virtio_net_irq = IrqIoapic(
        ioapic_id=0,
        pin=VIRTIO_NET_PCI_IRQ,
        vector=1,
        id=16,
        trigger=IrqIoapic.Trigger.LEVEL,
        polarity=IrqIoapic.Polarity.ACTIVELOW,
    )
    eth_driver.add_irq(virtio_net_irq)


def x86_virtio_blk(blk_driver):
    blk_requests_mr = SystemDescription.MemoryRegion(
        sdf, "virtio_requests", 0x10000, paddr=VIRTIO_BLK_VQUEUES_PADDR
    )
    sdf.add_mr(blk_requests_mr)
    blk_requests_map = SystemDescription.Map(blk_requests_mr, 0x2020_0000, "rw", cached=False)
    blk_driver.add_map(blk_requests_map)

    blk_virtio_metadata_mr = SystemDescription.MemoryRegion(
        sdf, "virtio_metadata", 0x10000, paddr=VIRTIO_BLK_DATA_PADDR
    )
    sdf.add_mr(blk_virtio_metadata_mr)
    blk_virtio_metadata_map = SystemDescription.Map(
        blk_virtio_metadata_mr, 0x2021_0000, "rw"
    )
    blk_driver.add_map(blk_virtio_metadata_map)

    virtio_blk_regs = SystemDescription.MemoryRegion(
        sdf, "virtio_blk_regs", 0x4000, paddr=VIRTIO_BLK_PCI_BAR_PADDR
    )
    sdf.add_mr(virtio_blk_regs)
    virtio_blk_regs_map = SystemDescription.Map(
        virtio_blk_regs, 0x6000_0000, "rw", cached=False
    )
    blk_driver.add_map(virtio_blk_regs_map)

    virtio_blk_irq = IrqIoapic(
        ioapic_id=0,
        pin=VIRTIO_BLK_PCI_IRQ,
        vector=2,
        id=17,
        trigger=IrqIoapic.Trigger.LEVEL,
        polarity=IrqIoapic.Polarity.ACTIVELOW,
    )
    blk_driver.add_irq(virtio_blk_irq)


def x86_serial(serial_driver):
    serial_port = SystemDescription.IoPort(0x3F8, 8, 0)
    serial_driver.add_ioport(serial_port)
    serial_irq = SystemDescription.IrqIoapic(0, 4, 0, id=1)
    serial_driver.add_irq(serial_irq)


# P1: the passed-through device (QEMU -device virtio-blk-pci,addr=0x7 on q35; SeaBIOS places its
# 64-bit BAR4 here; the VMM checks it at boot, p1/passthrough.c) and where the guest sees that BAR
P1_PT_BDF = "00:07.0"
P1_PT_BAR_PADDR = 0xFEBF_C000
P1_PT_BAR_SIZE = 0x4000
P1_PT_BAR_GPA = 0x4007_0000
P1_PT_DOMAIN_ID = 1
# P2: the device's MSI-X BAR (QEMU virtio-pci with vectors=N: BAR1, one page with the table and the PBA;
# SeaBIOS places it here, checked at boot by p1/msix.c). Mapped into the VMM only: the guest's accesses
# to its copy of this BAR trap into the VMM, which writes the real table with host vectors.
P1_PT_MSIX_PADDR = 0xFEBC_4000
P1_PT_MSIX_VADDR = 0x3000_0000
# host vectors for the first P1_MSIX_MAX table entries: IRQ handlers for (00:07.0, handle i), IRQControl
# vector argument 30 + i (CPU vector 0x4e + i), channels 50 + i (p1/msix.h)
P1_MSIX_MAX = 4
P1_MSIX_IRQ = 30
P1_MSIX_CH = 50
P1_GUEST_RAM_GPA = 0x0
PT_DOMAIN = True  # --pt-domain off: build the same system without the device's IOMMU domain


def add_io_address_space(xml: str) -> str:
    """The device's AMD-Vi domain: the guest's RAM at I/O address = guest physical address, and
    nothing else. sdfgen has no element for it; the Microkit 2.3.1 tool and initialiser do."""
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    # The tool keeps an IOMMU-mapped MR at 4 KiB pages unless told otherwise: 65 536 frames of guest RAM
    # would then be mapped (and their caps copied) twice more and exhaust the initialiser's CSpace.
    # 2 MiB frames, as without the iomap; the kernel maps them into the domain as one entry each
    # (kernel-patches/amdvi/0002).
    for mr in root.iter("memory_region"):
        if mr.get("name") == "guest_ram":
            mr.set("page_size", hex(0x200000))
    if not PT_DOMAIN:
        # negative check: the device gets no I/O address space, its DTE stays "deny"
        ET.indent(root)
        return ET.tostring(root, encoding="unicode") + "\n"
    ias = ET.SubElement(root, "io_address_space", name="p1_pt_dev", peripheral_id=P1_PT_BDF,
                        domain_id=str(P1_PT_DOMAIN_ID))
    ET.SubElement(ias, "iomap", mr="guest_ram", iovaddr=hex(P1_GUEST_RAM_GPA), perms="rw")
    ET.indent(root)
    return ET.tostring(root, encoding="unicode") + "\n"


def generate(
    sdf_file: str,
    output_dir: str,
    dtb: Optional[DeviceTree],
    client_dtb: Optional[DeviceTree],
):
    # Client VM
    # We build the VMM with LLVM UBSAN to detect UB which can use more than the default amount of
    # stack space.
    vmm_client0 = ProtectionDomain(
        "CLIENT_VMM", "client_vmm.elf", priority=0, stack_size=0x4000
    )
    vm_client0 = VirtualMachine("client_linux", [VirtualMachine.Vcpu(id=0)])
    client0 = Vmm(sdf, vmm_client0, vm_client0, client_dtb)
    sdf.add_pd(vmm_client0)

    # Serial subsystem
    serial_driver = ProtectionDomain("serial_driver", "serial_driver.elf", priority=200)
    serial_virt_tx = ProtectionDomain(
        "serial_virt_tx", "serial_virt_tx.elf", priority=199
    )
    # Increase the stack size as running with UBSAN uses more stack space than normal.
    serial_virt_rx = ProtectionDomain(
        "serial_virt_rx", "serial_virt_rx.elf", priority=199, stack_size=0x2000
    )

    serial_node = None
    if board.arch != SystemDescription.Arch.X86_64:
        serial_node = dtb.node(board.serial)
        assert serial_node is not None

    serial_system = Sddf.Serial(
        sdf,
        serial_node,
        serial_driver,
        serial_virt_tx,
        virt_rx=serial_virt_rx,
        enable_color=False,
    )
    serial_system.add_client(vmm_client0)

    pds = [
        serial_driver,
        serial_virt_tx,
        serial_virt_rx,
    ]
    for pd in pds:
        sdf.add_pd(pd)

    # Timer subsystem (Maaxboard specific as its blk driver needs a timer)
    if board.name == "maaxboard":
        timer_node = dtb.node(board.timer)
        assert timer_node is not None

        timer_driver = ProtectionDomain(
            "timer_driver", "timer_driver.elf", priority=210
        )
        timer_system = Sddf.Timer(sdf, timer_node, timer_driver)

        timer_system.add_client(blk_driver)
        sdf.add_pd(timer_driver)

        assert timer_system.connect()
        assert timer_system.serialise_config(output_dir)

    # x86 specific stuff
    elif board.name in X86_BOARDS:
        x86_serial(serial_driver)
        # P1: the VMM reads the real PCI configuration space of the passed-through device
        # through the host mechanism #1 ports (0xCF8 address, 0xCFC data)
        vmm_client0.add_ioport(SystemDescription.IoPort(0xCF8, 8, 0))
        # P1: the passed-through device's memory BAR, in the guest's NPT as uncached device memory
        pt_bar = MemoryRegion(sdf, "p1_pt_bar", P1_PT_BAR_SIZE, paddr=P1_PT_BAR_PADDR)
        sdf.add_mr(pt_bar)
        vm_client0.add_map(Map(pt_bar, vaddr=P1_PT_BAR_GPA, perms="rw", cached=False))
        # P2: its MSI-X table page, for the VMM only (uncached); and one host vector per table entry. Issuing
        # the handler (GetMSI) is what makes the kernel enable the IOMMU's remapping entry for (00:07.0, vector)
        pt_msix = MemoryRegion(sdf, "p1_pt_msix", 0x1000, paddr=P1_PT_MSIX_PADDR)
        sdf.add_mr(pt_msix)
        vmm_client0.add_map(Map(pt_msix, vaddr=P1_PT_MSIX_VADDR, perms="rw", cached=False))
        bus, dev, fn = (int(x, 16) for x in P1_PT_BDF.replace(".", ":").split(":"))
        for i in range(P1_MSIX_MAX):
            vmm_client0.add_irq(IrqMsi(bus, dev, fn, vector=P1_MSIX_IRQ + i, handle=i, id=P1_MSIX_CH + i))
        # its INTx: the q35 PCI interrupt lines (IOAPIC pins 16-23, level, active low), channels 40-47
        for i in range(8):
            vmm_client0.add_irq(IrqIoapic(ioapic_id=0, pin=16 + i, vector=20 + i, id=40 + i,
                                          trigger=IrqIoapic.Trigger.LEVEL,
                                          polarity=IrqIoapic.Polarity.ACTIVELOW))

        guest_ram_mr = MemoryRegion(sdf, name="guest_ram", size=0x1000_0000)
        sdf.add_mr(guest_ram_mr)
        vmm_client0.add_map(Map(guest_ram_mr, vaddr=0x20000000, perms="rw"))
        vm_client0.add_map(Map(guest_ram_mr, vaddr=0x0, perms="rwx"))

        timer_driver = ProtectionDomain(
            "timer_driver", "timer_driver.elf", priority=254
        )
        timer_system = Sddf.Timer(sdf, None, timer_driver)
        timer_system.add_client(vmm_client0)
        sdf.add_pd(timer_driver)
        add_x86_hpet(sdf, timer_driver)
        assert timer_system.connect()
        assert timer_system.serialise_config(output_dir)

    assert serial_system.connect()
    assert serial_system.serialise_config(output_dir)
    assert client0.connect()
    assert client0.serialise_config(output_dir)

    with open(f"{output_dir}/{sdf_file}", "w+") as f:
        f.write(add_io_address_space(sdf.render()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dtb", required=False)
    parser.add_argument("--client-dtb", required=False)
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=[b.name for b in BOARDS])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")
    parser.add_argument("--pt-domain", choices=["on", "off"], default="on")

    args = parser.parse_args()
    PT_DOMAIN = args.pt_domain == "on"

    board = next(filter(lambda b: b.name == args.board, BOARDS))

    paddr_top = board.paddr_top
    if board.name in X86_BOARDS:
        # We don't use the value from sDDF common files so that we have
        # freedom to move memory regions around.
        paddr_top = 0x5000_0000

    sdf = SystemDescription(board.arch, paddr_top)

    sddf = Sddf(args.sddf)

    dtb = None
    client_dtb = None
    if board.arch != SystemDescription.Arch.X86_64:
        if args.dtb is None or args.client_dtb is None:
            print("--dtb and --client-dtb must be provided for non x86 targets")

        with open(args.dtb, "rb") as f:
            dtb = DeviceTree(f.read())

        with open(args.client_dtb, "rb") as f:
            client_dtb = DeviceTree(f.read())

    generate(args.sdf, args.output, dtb, client_dtb)
