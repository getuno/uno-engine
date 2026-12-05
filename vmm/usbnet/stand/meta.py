# Copyright 2025, UNSW
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm USB-net stand: the X1 system (Linux guest on Intel VT-x, x1/meta.py) with the network served by the
# USB Ethernet driver PD "usb" (usbnet/sddf/usbnet_driver.c over usbh.h) instead of the virtio-net driver.
# QEMU: -device qemu-xhci,addr=0x2.0 -device usb-net,bus=xhci.0,... — one image drives both of usb-net's
# functions (policy ecm: configuration 1 CDC-ECM, rndis: configuration 2). Layout 1 (lead, 26.11): the xHCI
# host is a library in the "usb" PD, so that PD owns the controller's MMIO and interrupt.
#
# Host device facts below hold for QEMU's "pc" machine with SeaBIOS only: measured 26.11 with QEMU 11.1.2
# (`info pci`): qemu-xhci at 00:02.0 gets IRQ 10 (pin A) and BAR0 (64-bit memory) at 0xfebf4000..0xfebf7fff;
# virtio-blk at 00:03.0 keeps IRQ 11 and BAR4 at 0xfebfc000 as in x1/meta.py; usb-net enumerates at full speed
# (12 Mb/s). The x86 virtio-blk, COM1 and HPET parts are x1/meta.py's.
import argparse
import importlib.util
import os
import struct
import xml.etree.ElementTree as ET
from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf, Vmm
from importlib.metadata import version

assert version("sdfgen").split(".")[1] == "35", "Unexpected sdfgen version"

# A's xHCI host metaprogram (usb/meta.py): add_usb_host() maps the controller and writes .usb_driver_config
_usb_spec = importlib.util.spec_from_file_location(
    "usb_meta", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "usb", "meta.py"))
usb_meta = importlib.util.module_from_spec(_usb_spec)
_usb_spec.loader.exec_module(usb_meta)

ProtectionDomain = SystemDescription.ProtectionDomain
VirtualMachine = SystemDescription.VirtualMachine
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
IrqIoapic = SystemDescription.IrqIoapic
IoPort = SystemDescription.IoPort

GUEST_RAM_SIZE = 0x1000_0000
GUEST_RAM_VMM_VADDR = 0x2000_0000

# virtio-blk as in x1/meta.py (the guest's root disk)
VIRTIO_BLK_VQUEUES_PADDR = 0x5FDF_0000
VIRTIO_BLK_DATA_PADDR = 0x5FFF_0000
VIRTIO_BLK_PCI_BAR_PADDR = 0xFEBF_C000
VIRTIO_BLK_PCI_IRQ = 11

# the "usb" PD: fixed physical addresses for the frame regions (QEMU -m 2G; sdfgen's own allocator works
# below 0x5000_0000, x1 keeps virtio rings at 0x7A00_0000: these are free)
USBNET_RX_DMA_PADDR = 0x7A00_0000   # sDDF net RX data (frames the driver writes), 1 MiB
USBNET_RX_DMA_SIZE = 0x10_0000
XHCI_MMIO_SIZE = 0x4000

# vaddrs in the "usb" PD
USB_VADDR_XHCI = 0x6000_0000
USB_VADDR_TX_DATA = 0x6100_0000     # the client's TX data region (added after render, see below)
USB_VADDR_RX_DMA = 0x6200_0000
USB_VADDR_STATUS = 0x6400_0000
USB_VADDR_XHCI_DMA = 0x6500_0000    # the xHCI host's own DMA (rings, contexts, scratchpads; usb/xhci.c)
XHCI_DMA_PADDR = 0x7A20_0000
XHCI_DMA_SIZE = 0x10_0000
XHCI_IRQ_CH = 16                    # the usb PD's channel for the controller's interrupt
XHCI_CFG_IOPORT_ID = 2              # the usb PD's I/O port id for 0xCF8..0xCFF

POLICY = {"ecm": 0, "rndis": 1, "only-ecm": 2, "only-rndis": 3}  # usbnet_policy_t

CLIENT_NAME = "CLIENT_VMM"
TX_DATA_MR = f"generic/net/tx/data/client/{CLIENT_NAME}"  # sdfgen's name for the client's TX data region


def x86_virtio_blk(sdf, blk_driver):
    blk_requests_mr = MemoryRegion(sdf, "virtio_requests", 0x10000, paddr=VIRTIO_BLK_VQUEUES_PADDR)
    sdf.add_mr(blk_requests_mr)
    blk_driver.add_map(Map(blk_requests_mr, 0x2020_0000, "rw", cached=False))

    blk_virtio_metadata_mr = MemoryRegion(sdf, "virtio_metadata", 0x10000, paddr=VIRTIO_BLK_DATA_PADDR)
    sdf.add_mr(blk_virtio_metadata_mr)
    blk_driver.add_map(Map(blk_virtio_metadata_mr, 0x2021_0000, "rw"))

    virtio_blk_regs = MemoryRegion(sdf, "virtio_blk_regs", 0x4000, paddr=VIRTIO_BLK_PCI_BAR_PADDR)
    sdf.add_mr(virtio_blk_regs)
    blk_driver.add_map(Map(virtio_blk_regs, 0x6000_0000, "rw", cached=False))

    blk_driver.add_irq(IrqIoapic(ioapic_id=0, pin=VIRTIO_BLK_PCI_IRQ, vector=2, id=17,
                                 trigger=IrqIoapic.Trigger.LEVEL, polarity=IrqIoapic.Polarity.ACTIVELOW))


def x86_serial(serial_driver):
    serial_driver.add_ioport(IoPort(0x3F8, 8, 0))
    serial_driver.add_irq(IrqIoapic(0, 4, 0, id=1))


def pack_region(vaddr, paddr, size):
    return struct.pack("<QQQ", vaddr, paddr, size)


def write_usbnet_config(path, policy, tick_ns, rx_dma, status_mr, tx_regions):
    """usbnet_config_t (usbnet/sddf/usbnet_config.h): magic[8], policy u8, num_tx u8, pad[2], tick lo/hi u32,
    4 bytes padding (the next field is 8-byte aligned), rx_data, status, tx_data[8] regions."""
    assert len(tx_regions) <= 8
    blob = b"usbnet/1" + struct.pack("<BBxxIIxxxx", policy, len(tx_regions), tick_ns & 0xFFFF_FFFF, tick_ns >> 32)
    blob += pack_region(*rx_dma) + pack_region(*status_mr)
    for r in tx_regions:
        blob += pack_region(*r)
    blob += pack_region(0, 0, 0) * (8 - len(tx_regions))
    assert len(blob) == 264, len(blob)
    with open(path, "wb") as f:
        f.write(blob)


def write_usbh_config(path, mmio, irq_ch, pci_bdf, cfg_port):
    """usbh_config_t (usbnet/sddf/usbh_config.h): magic[8], mmio region, irq_ch u8, bus/dev/fn u8, cfg_port u16,
    flags u16."""
    bus, dev, fn = pci_bdf
    blob = b"usbh/1\0\0" + pack_region(*mmio) + struct.pack("<BBBBHH", irq_ch, bus, dev, fn, cfg_port,
                                                              1 if cfg_port else 0)
    assert len(blob) == 40, len(blob)
    with open(path, "wb") as f:
        f.write(blob)


def generate(sdf, sddf, board, sdf_file, output_dir, partition, policy, tick_ms, xhci_bar, xhci_irq, client_mac):
    vmm_client0 = ProtectionDomain(CLIENT_NAME, "client_vmm.elf", priority=0, stack_size=0x4000)
    vm_client0 = VirtualMachine("client_linux", [VirtualMachine.Vcpu(id=0)])
    client0 = Vmm(sdf, vmm_client0, vm_client0, None)
    sdf.add_pd(vmm_client0)

    # Serial subsystem
    serial_driver = ProtectionDomain("serial_driver", "serial_driver.elf", priority=200)
    serial_virt_tx = ProtectionDomain("serial_virt_tx", "serial_virt_tx.elf", priority=199)
    serial_virt_rx = ProtectionDomain("serial_virt_rx", "serial_virt_rx.elf", priority=199, stack_size=0x2000)
    serial_system = Sddf.Serial(sdf, None, serial_driver, serial_virt_tx, virt_rx=serial_virt_rx, enable_color=False)
    serial_system.add_client(vmm_client0)
    for pd in (serial_driver, serial_virt_tx, serial_virt_rx):
        sdf.add_pd(pd)

    # Net subsystem: the "usb" PD is the net driver. Full budget: it copies frames and serves the controller.
    usb = ProtectionDomain("usb", "usbnet_driver.elf", priority=101, stack_size=0x4000)
    net_virt_tx = ProtectionDomain("net_virt_tx", "network_virt_tx.elf", priority=100, budget=20000)
    net_virt_rx = ProtectionDomain("net_virt_rx", "network_virt_rx.elf", priority=99)
    rx_dma = MemoryRegion(sdf, "usbnet_rx_dma", USBNET_RX_DMA_SIZE, paddr=USBNET_RX_DMA_PADDR)
    sdf.add_mr(rx_dma)
    net_system = Sddf.Net(sdf, None, usb, net_virt_tx, net_virt_rx, rx_dma_mr=rx_dma)
    client0_net_copier = ProtectionDomain("client0_net_copier", "network_copy.elf", priority=98, budget=20000)
    for pd in (usb, net_virt_rx, net_virt_tx, client0_net_copier):
        sdf.add_pd(pd)
    net_system.add_client_with_copier(vmm_client0, client0_net_copier, mac_addr=client_mac)

    # the usb PD's own regions: RX data (to copy frames into), status page; USB buffers come from the host's heap
    usb.add_map(Map(rx_dma, USB_VADDR_RX_DMA, "rw"))
    status_mr = MemoryRegion(sdf, "usbnet_status", 0x1000)
    sdf.add_mr(status_mr)
    usb.add_map(Map(status_mr, USB_VADDR_STATUS, "rw"))
    # the controller: BAR 0 (uncached), INTx on the IOAPIC, PCI config ports, the host's DMA region
    usb_drv_config = usb_meta.add_usb_host(sdf, usb, bar=xhci_bar, bdf="00:02.0", irq=f"ioapic:{xhci_irq}",
                                           mmio_size=XHCI_MMIO_SIZE, mmio_vaddr=USB_VADDR_XHCI,
                                           dma_paddr=XHCI_DMA_PADDR, dma_size=XHCI_DMA_SIZE, dma_vaddr=USB_VADDR_XHCI_DMA,
                                           irq_ch=XHCI_IRQ_CH, cfg_ioport_id=XHCI_CFG_IOPORT_ID, ioapic_vector=1)

    # Block subsystem
    blk_driver = ProtectionDomain("blk_driver", "blk_driver.elf", priority=200)
    blk_virt = ProtectionDomain("blk_virt", "blk_virt.elf", priority=199, stack_size=0x2000)
    blk_system = Sddf.Blk(sdf, None, blk_driver, blk_virt)
    blk_system.add_client(vmm_client0, partition=partition)
    for pd in (blk_driver, blk_virt):
        sdf.add_pd(pd)

    x86_serial(serial_driver)
    x86_virtio_blk(sdf, blk_driver)

    guest_ram_mr = MemoryRegion(sdf, name="guest_ram", size=GUEST_RAM_SIZE)
    sdf.add_mr(guest_ram_mr)
    vmm_client0.add_map(Map(guest_ram_mr, vaddr=GUEST_RAM_VMM_VADDR, perms="rw"))
    vm_client0.add_map(Map(guest_ram_mr, vaddr=0x0, perms="rwx"))

    timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=254)
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    timer_system.add_client(vmm_client0)
    timer_system.add_client(usb)  # RNDIS response timeouts (usbnet_tick)
    sdf.add_pd(timer_driver)
    add_x86_hpet(sdf, timer_driver)

    assert timer_system.connect()
    assert timer_system.serialise_config(output_dir)
    assert serial_system.connect()
    assert serial_system.serialise_config(output_dir)
    assert blk_system.connect()
    assert blk_system.serialise_config(output_dir)
    assert net_system.connect()
    assert net_system.serialise_config(output_dir)
    assert client0.connect()
    assert client0.serialise_config(output_dir)

    # The client's TX data region is created inside sdfgen (no handle): map it into the usb PD by editing the
    # rendered system, and read its physical address (the io address the TX queue carries) for the config.
    root = ET.fromstring(sdf.render())
    tx_mr = next(mr for mr in root.iter("memory_region") if mr.get("name") == TX_DATA_MR)
    tx_size = int(tx_mr.get("size"), 0)
    tx_paddr = int(tx_mr.get("phys_addr"), 0)
    usb_pd = next(pd for pd in root.iter("protection_domain") if pd.get("name") == "usb")
    ET.SubElement(usb_pd, "map", mr=TX_DATA_MR, vaddr=hex(USB_VADDR_TX_DATA), perms="r")
    ET.indent(root, space="    ")
    with open(f"{output_dir}/{sdf_file}", "w") as f:
        f.write(ET.tostring(root, encoding="unicode") + "\n")

    write_usbnet_config(f"{output_dir}/usbnet_config.data", POLICY[policy], tick_ms * 1_000_000,
                        (USB_VADDR_RX_DMA, USBNET_RX_DMA_PADDR, USBNET_RX_DMA_SIZE),
                        (USB_VADDR_STATUS, 0, 0x1000),
                        [(USB_VADDR_TX_DATA, tx_paddr, tx_size)])
    write_usbh_config(f"{output_dir}/usbh_config.data", (USB_VADDR_XHCI, xhci_bar, XHCI_MMIO_SIZE),
                      irq_ch=XHCI_IRQ_CH, pci_bdf=(0, 2, 0), cfg_port=0xCF8)   # the null host's section
    with open(f"{output_dir}/usb_driver.data", "wb") as f:                     # A's xHCI host's section
        f.write(usb_drv_config)
    print(f"[usbnet meta] policy {policy}, xHCI BAR {xhci_bar:#x} IRQ pin {xhci_irq}, client MAC {client_mac}, "
          f"TX data {TX_DATA_MR} paddr {tx_paddr:#x} size {tx_size:#x}, tick {tick_ms} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=["x86_64_generic_vtx"])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")
    parser.add_argument("--policy", default="ecm", choices=sorted(POLICY))
    parser.add_argument("--tick-ms", type=int, default=100, help="usbnet_tick period, 0 = no timer")
    parser.add_argument("--xhci-bar", type=lambda s: int(s, 0), default=0xFEBF_4000,
                        help="xHCI BAR 0 as SeaBIOS assigns it (QEMU pc, slot 2)")
    parser.add_argument("--xhci-irq", type=int, default=10, help="xHCI INTx pin on IOAPIC 0 (QEMU pc, slot 2)")
    parser.add_argument("--client-mac", default="52:54:00:12:34:56")
    args = parser.parse_args()

    board = next(filter(lambda b: b.name == args.board, BOARDS))
    sdf = SystemDescription(board.arch, 0x5000_0000)
    sddf = Sddf(args.sddf)
    partition = int(args.partition) if args.partition else board.partition
    generate(sdf, sddf, board, args.sdf, args.output, partition, args.policy, args.tick_ms, args.xhci_bar,
             args.xhci_irq, args.client_mac)
