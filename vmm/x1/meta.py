# Copyright 2025, UNSW
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm X1: system of a Linux guest on Intel VT-x, board x86_64_generic_vtx (our kernel).
# Derived from v5/meta.py (libvmm d2e3716 examples/virtio_pci/meta.py), x86 only: a Linux VM in
# CLIENT_VMM with virtio console/blk/net served by sDDF drivers (pc99 UART, virtio-pci blk and
# net of QEMU), plus the HPET timer driver (the VMM measures the TSC frequency against it; guest
# timeouts use the VMX preemption timer, so the timer driver never notifies the VMM here).
#
# Everything below that names a host device is true for QEMU's "pc" machine only (COM1 at 0x3f8
# on IOAPIC pin 4, virtio-pci at fixed BARs with legacy INTx on pins 10/11, HPET in legacy
# replacement mode on pin 2). None of it holds on the test server — docs/X1_G1_HW.md §4.
import argparse
from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf, Vmm
from importlib.metadata import version

assert version("sdfgen").split(".")[1] == "35", "Unexpected sdfgen version"

ProtectionDomain = SystemDescription.ProtectionDomain
VirtualMachine = SystemDescription.VirtualMachine
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
IrqIoapic = SystemDescription.IrqIoapic

GUEST_RAM_SIZE = 0x1000_0000
GUEST_RAM_VMM_VADDR = 0x2000_0000

# these need to match what the sDDF virtio-pci drivers hardcode (no PCI driver in sDDF yet)
VIRTIO_NET_VQUEUES_PADDR = 0x7A00_0000
VIRTIO_BLK_VQUEUES_PADDR = 0x5FDF_0000
VIRTIO_BLK_DATA_PADDR = 0x5FFF_0000
# these need to match what QEMU (SeaBIOS) sets up for -device virtio-net-pci,addr=0x2.0 and
# -device virtio-blk-pci,addr=0x3.0 on the "pc" machine
VIRTIO_NET_PCI_BAR_PADDR = 0xFEBF_8000
VIRTIO_NET_PCI_IRQ = 10
VIRTIO_BLK_PCI_BAR_PADDR = 0xFEBF_C000
VIRTIO_BLK_PCI_IRQ = 11


def x86_virtio_net(sdf, eth_driver):
    hw_net_rings = MemoryRegion(sdf, "hw_net_rings", 0x10000, paddr=VIRTIO_NET_VQUEUES_PADDR)
    sdf.add_mr(hw_net_rings)
    eth_driver.add_map(Map(hw_net_rings, 0x7000_0000, "rw", cached=False))

    virtio_net_regs = MemoryRegion(sdf, "virtio_net_regs", 0x4000, paddr=VIRTIO_NET_PCI_BAR_PADDR)
    sdf.add_mr(virtio_net_regs)
    eth_driver.add_map(Map(virtio_net_regs, 0x6000_0000, "rw", cached=False))

    eth_driver.add_irq(IrqIoapic(ioapic_id=0, pin=VIRTIO_NET_PCI_IRQ, vector=1, id=16,
                                 trigger=IrqIoapic.Trigger.LEVEL, polarity=IrqIoapic.Polarity.ACTIVELOW))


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
    serial_driver.add_ioport(SystemDescription.IoPort(0x3F8, 8, 0))
    serial_driver.add_irq(IrqIoapic(0, 4, 0, id=1))


def generate(sdf, sddf, board, sdf_file: str, output_dir: str, partition: int):
    # The VMM is built with LLVM UBSAN, which can use more than the default amount of stack.
    vmm_client0 = ProtectionDomain("CLIENT_VMM", "client_vmm.elf", priority=0, stack_size=0x4000)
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

    # Net subsystem
    eth_driver = ProtectionDomain("eth_driver", "eth_driver.elf", priority=101, budget=100, period=400)
    net_virt_tx = ProtectionDomain("net_virt_tx", "network_virt_tx.elf", priority=100, budget=20000)
    net_virt_rx = ProtectionDomain("net_virt_rx", "network_virt_rx.elf", priority=99)
    net_system = Sddf.Net(sdf, None, eth_driver, net_virt_tx, net_virt_rx)
    client0_net_copier = ProtectionDomain("client0_net_copier", "network_copy.elf", priority=98, budget=20000)
    for pd in (eth_driver, net_virt_rx, net_virt_tx, client0_net_copier):
        sdf.add_pd(pd)
    net_system.add_client_with_copier(vmm_client0, client0_net_copier)

    # Block subsystem
    blk_driver = ProtectionDomain("blk_driver", "blk_driver.elf", priority=200)
    blk_virt = ProtectionDomain("blk_virt", "blk_virt.elf", priority=199, stack_size=0x2000)
    blk_system = Sddf.Blk(sdf, None, blk_driver, blk_virt)
    blk_system.add_client(vmm_client0, partition=partition)
    for pd in (blk_driver, blk_virt):
        sdf.add_pd(pd)

    x86_serial(serial_driver)
    x86_virtio_net(sdf, eth_driver)
    x86_virtio_blk(sdf, blk_driver)

    # Guest RAM: one region, mapped into the VMM and (through EPT) into the guest at GPA 0.
    guest_ram_mr = MemoryRegion(sdf, name="guest_ram", size=GUEST_RAM_SIZE)
    sdf.add_mr(guest_ram_mr)
    vmm_client0.add_map(Map(guest_ram_mr, vaddr=GUEST_RAM_VMM_VADDR, perms="rw"))
    vm_client0.add_map(Map(guest_ram_mr, vaddr=0x0, perms="rwx"))

    timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=254)
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    timer_system.add_client(vmm_client0)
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

    with open(f"{output_dir}/{sdf_file}", "w+") as f:
        f.write(sdf.render())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=["x86_64_generic_vtx"])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")
    args = parser.parse_args()

    board = next(filter(lambda b: b.name == args.board, BOARDS))
    # Not the value from sDDF's board file, so that we are free to move memory regions around.
    sdf = SystemDescription(board.arch, 0x5000_0000)
    sddf = Sddf(args.sddf)
    partition = int(args.partition) if args.partition else board.partition
    generate(sdf, sddf, board, args.sdf, args.output, partition)
