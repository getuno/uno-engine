# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm USB: the xHCI host as a library in a class drivers' PD (usb/usbh.h, layout 1).
#
# add_usb_host(sdf, pd, bar, bdf, irq) gives a PD what usb/xhci.c needs — the controller's BAR0 mapping,
# the DMA pool, the PCI configuration I/O ports and the interrupt (MSI or an IOAPIC pin) — and returns the
# bytes of its .usb_driver_config section (usb/usb_sys.h). Other stands (D's usbnet) import this module.
#
# Run as a program it builds the QEMU stand: timer_driver (sDDF tsc_hpet) + PD `usb` = xhci.c + usb_test.c
# (two class drivers: HID boot keyboard and CDC-ECM check). Writes usb_driver.data, the timer configs and
# the SDF.
import argparse
import struct

from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf

ProtectionDomain = SystemDescription.ProtectionDomain
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
IrqMsi = SystemDescription.IrqMsi
IrqIoapic = SystemDescription.IrqIoapic
IoPort = SystemDescription.IoPort

IRQ_INT_OFFSET = 0x30        # seL4 x86: CPU vector = 0x30 + the IRQControl vector argument
MSI_VECTOR_ARG = 20          # unique among the system's IRQ vector arguments (HPET uses 107)
IOAPIC_VECTOR_ARG = 3
IRQ_CH = 2                   # the PD's channel of the xHCI interrupt
CFG_IOPORT_ID = 5

MMIO_VADDR = 0x6000_0000
MMIO_SIZE = 0x4000
DMA_VADDR = 0x7000_0000
DMA_PADDR = 0x7B00_0000
DMA_SIZE = 0x10_0000

USB_DRV_MAGIC = b"uXHC\x01"
USB_DRV_VERSION = 4
# usb_sys.h USB_CFG_IOPORT_NONE: the PD has no 0xCF8 (another PD's: Microkit gives a port to one PD)
CFG_IOPORT_NONE = 0xFF
# usb_sys.h enum usb_window_mode: where BAR0 is mapped from (docs/PCI_WINDOW.md)
WINDOW_FIXED, WINDOW_PCI = 0, 1
PCI_ANY = (0xFF, 0xFF, 0xFF)      # usb_sys.h USB_PCI_ANY: the driver finds the first xHCI class device itself
# the xHCI class's placeholder address of a PCI window: manager/patches/rust-sel4/0002-capdl-pci-window.patch
# UNO_PCI_WINDOWS (xhci); the initialiser creates the window's frames at the BAR0 of the first xHCI controller
XHCI_WINDOW_PLACEHOLDER = 0xF940_0000
XHCI_WINDOW_MAX = 4 << 20


def parse_bdf(s):
    if s == "any":
        return PCI_ANY
    bus, rest = s.split(":")
    dev, fn = rest.split(".")
    return int(bus, 16), int(dev, 16), int(fn, 16)


def pack_driver_config(irq_mode, msi_vector, bdf, mmio_paddr, dma_paddr=DMA_PADDR, dma_size=DMA_SIZE,
                       mmio_vaddr=MMIO_VADDR, dma_vaddr=DMA_VADDR, mmio_size=MMIO_SIZE, irq_ch=IRQ_CH,
                       cfg_ioport_id=CFG_IOPORT_ID, window=WINDOW_FIXED):
    b = struct.pack("<5sBBBBBBBBBBx", USB_DRV_MAGIC, USB_DRV_VERSION, irq_mode, irq_ch, msi_vector,
                    bdf[0], bdf[1], bdf[2], cfg_ioport_id, 0xFF, window)
    b += struct.pack("<QQQQQQ", mmio_vaddr, mmio_paddr, mmio_size, dma_vaddr, dma_paddr, dma_size)
    assert len(b) == 64
    return b


def add_usb_host(sdf, pd, bar=0xFEBF_C000, bdf="00:04.0", irq="msi", mmio_size=MMIO_SIZE, dma_paddr=DMA_PADDR, dma_size=DMA_SIZE,
                 mmio_vaddr=MMIO_VADDR, dma_vaddr=DMA_VADDR, irq_ch=IRQ_CH, cfg_ioport_id=CFG_IOPORT_ID,
                 ioapic_vector=IOAPIC_VECTOR_ARG, msi_vector=MSI_VECTOR_ARG, name="xhci", window="fixed", cfg_ioport="own"):
    """Map the xHCI controller into `pd` and return its .usb_driver_config bytes.

    bar: physical address of the controller's BAR0 (QEMU pc with -device qemu-xhci,addr=0x4.0: 0xFEBFC000;
    the driver checks it against PCI config space and stops with both values if they differ).
    bdf: "bus:dev.fn", or "any": the first xHCI class controller on the bus (the driver walks PCI itself).
    irq: "msi" | "ioapic:<pin>" | "none" (polling from the PD's own timer only).
    window: "fixed" (BAR0 at `bar`), or "pci" (docs/PCI_WINDOW.md): the registers are a window of mmio_size at the
    xHCI class's placeholder, which the capDL initialiser (built with 0002-capdl-pci-window.patch) moves to the BAR0
    of the first xHCI controller it finds; `bar` is ignored and bdf should be "any". One image for any laptop.
    cfg_ioport: "own" (the PD gets 0xCF8..0xCFF as I/O port cfg_ioport_id), or "none": another PD holds 0xCF8 (next to
    the NVMe driver); the driver then never touches configuration space, so only window="pci" with irq="none" (the
    PD polls the host from its timer, usbh_poll), and the capDL initialiser switches the controller's memory space
    and bus master on while it walks the bus (docs/PCI_WINDOW.md, docs/USBNET.md §6).
    The PD must also be a client of the sDDF timer (Sddf.Timer.add_client) and link usb/xhci.c."""
    assert bar % 0x1000 == 0 and dma_paddr % 0x1000 == 0 and dma_size % 0x1000 == 0
    b = parse_bdf(bdf)
    assert mmio_size % 0x1000 == 0
    assert window in ("fixed", "pci"), "window: fixed | pci"
    assert cfg_ioport in ("own", "none"), "cfg_ioport: own | none"
    if cfg_ioport == "none" and (window != "pci" or irq != "none"):
        raise SystemExit("xHCI without 0xCF8 (cfg_ioport none): only window pci and irq none (polling)")
    if window == "pci":
        assert mmio_size <= XHCI_WINDOW_MAX, "the xHCI window is at most 4 MiB"
        bar = XHCI_WINDOW_PLACEHOLDER
    regs = MemoryRegion(sdf, f"{name}_regs", mmio_size, paddr=bar)
    sdf.add_mr(regs)
    pd.add_map(Map(regs, mmio_vaddr, "rw", cached=False))
    dma = MemoryRegion(sdf, f"{name}_dma", dma_size, paddr=dma_paddr)
    sdf.add_mr(dma)
    pd.add_map(Map(dma, dma_vaddr, "rw"))
    if cfg_ioport == "own":
        pd.add_ioport(IoPort(0xCF8, 8, cfg_ioport_id))
    else:
        cfg_ioport_id = CFG_IOPORT_NONE
    irq_mode, msi_data = 0, 0
    if irq == "msi":
        irq_mode, msi_data = 1, IRQ_INT_OFFSET + msi_vector
        # sdfgen 0.35 renders pcidev="bus:dev.fn" in decimal while the microkit tool parses the fields as hex
        # (00:14.0 rendered "0:20.0" is refused: 0x20 > 31). Feed sdfgen the numbers whose decimal text is our hex.
        # With bdf "any" the MSI's pcidev is 00:00.0: seL4 x86 only records it (no interrupt remapping), the driver
        # programs the vector into the device it finds (docs/PCI_WINDOW.md, the VT-d note).
        hexed = [0, 0, 0] if b == PCI_ANY else [int(f"{x:x}") for x in b]
        pd.add_irq(IrqMsi(hexed[0], hexed[1], hexed[2], vector=msi_vector, handle=0, id=irq_ch))
    elif irq.startswith("ioapic:"):
        irq_mode = 2
        pd.add_irq(IrqIoapic(0, int(irq.split(":")[1]), ioapic_vector, id=irq_ch,
                             trigger=IrqIoapic.Trigger.LEVEL, polarity=IrqIoapic.Polarity.ACTIVELOW))
    elif irq != "none":
        raise SystemExit("irq: msi | ioapic:<pin> | none")
    return pack_driver_config(irq_mode, msi_data, b, bar, dma_paddr, dma_size, mmio_vaddr, dma_vaddr, mmio_size,
                              irq_ch, cfg_ioport_id, WINDOW_PCI if window == "pci" else WINDOW_FIXED)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sddf", required=True)
    ap.add_argument("--board", required=True, choices=["x86_64_generic_vtx", "x86_64_generic_svm"])
    ap.add_argument("--output", required=True)
    ap.add_argument("--sdf", required=True)
    ap.add_argument("--bdf", default="00:04.0", help="PCI address of the xHCI controller, or 'any': the first of its class")
    ap.add_argument("--window", default="fixed", choices=["fixed", "pci"],
                    help="pci: BAR0 through a window the capDL initialiser moves to the controller found (docs/PCI_WINDOW.md)")
    ap.add_argument("--bar", type=lambda s: int(s, 0), default=0xFEBF_C000, help="physical address of its BAR0")
    ap.add_argument("--irq", default="msi", help="msi | ioapic:<pin> | none (polling)")
    ap.add_argument("--cfg-ioport", default="own", choices=["own", "none"],
                    help="none: no 0xCF8 for the PD (as next to the NVMe driver): window pci and irq none only")
    ap.add_argument("--mmio-size", type=lambda s: int(s, 0), default=MMIO_SIZE, help="size of BAR0 (lspci -v)")
    a = ap.parse_args()
    board = next(b for b in BOARDS if b.name == a.board)

    sdf = SystemDescription(board.arch, 0x5000_0000)
    Sddf(a.sddf)

    timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=254)
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    add_x86_hpet(sdf, timer_driver)
    sdf.add_pd(timer_driver)

    usb = ProtectionDomain("usb", "usb.elf", priority=200, stack_size=0x8000)
    sdf.add_pd(usb)
    timer_system.add_client(usb)
    config = add_usb_host(sdf, usb, bar=a.bar, bdf=a.bdf, irq=a.irq, mmio_size=a.mmio_size, window=a.window,
                          cfg_ioport=a.cfg_ioport)
    with open(f"{a.output}/usb_driver.data", "wb") as f:
        f.write(config)

    assert timer_system.connect()
    assert timer_system.serialise_config(a.output)
    with open(f"{a.output}/{a.sdf}", "w+") as f:
        f.write(sdf.render())


if __name__ == "__main__":
    main()
