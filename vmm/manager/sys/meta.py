# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm M1: system description of the VM manager stand (x86_64, board x86_64_generic_svm).
#   vm_manager      the VM manager (Rust). Its <cspace> gives it what Spark's "cells" patch of the
#                   Microkit tool can hand to a PD: a big CNode, untyped memory, an ASID pool, the
#                   SchedControl capability of core 0 and a capability to its own TCB.
#   timer_driver    sDDF HPET timer driver; the manager is its client (timeouts of its self-tests,
#                   and of the VMM cells it serves the sDDF timer protocol to).
#   controller      (--controller) test client of the uno-ctl protocol: two shared pages + a channel,
#                   and a third page with one word by which it holds the clock of uno-ctl's rate limit
#                   during the flood test (manager/sel4/mgr/src/server.rs, CtlClock).
#                   With --hw-fb (make m1-hw, docs/M1_HW.md) it also maps the server's framebuffer, to show
#                   the verdict on the screen (manager/sys/ctl_hw.c); with --hw-reset it owns the two
#                   one-byte ports that reset the machine afterwards (0xCF9, 0x64).
#                   On the service VM's stand (--tests 64, no controller) the manager gets both instead
#                   (manager/sys/mgr_hw.c: the service VM's verdict lines pass through the manager).
# VM cells are not here: the manager creates them at run time. Nor is the service VM (--tests 64, instead
# of the controller; svm/svm_vmm.c, docs/UNO_CTL_DRIVER.md): since R1 of gap 2.3 (docs/RING_CONTRACT_1110.md)
# it is a cell the manager builds at start from its built-in image, with the uno-ctl window and the
# channels the manager gives it (manager/sel4/mgr/src/backend/svm_cell.rs).
# Besides the SDF this writes mgr_config.data, the manager's `.mgr_config` section
# (manager/sel4/mgr/src/cfg.rs).
import argparse
import importlib.util
import os
import struct
import xml.etree.ElementTree as ET
from importlib.metadata import version

from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf

assert version("sdfgen").split(".")[1] == "35", "Unexpected sdfgen version"

ProtectionDomain = SystemDescription.ProtectionDomain
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel
IrqIoapic = SystemDescription.IrqIoapic

# Root-CNode slots of the manager (slot 0 is the Microkit CNode).
SLOT_CNODE = 1
SLOT_ASID_POOL = 2
SLOT_SCHED_CONTROL = 3
SLOT_TCB = 4
SLOT_UNTYPED = 8
NO_CHANNEL = 0xFF
MAX_UNTYPED = 8
# uno-vmm P2 (--pt-dev): what the manager needs to give a PCI device to VMs
SLOT_IRQ_CONTROL = 16
SLOT_IO_SPACE = 17
SLOT_ROOT_CNODE = 18
SLOT_BAR_UNTYPED = 19
MAX_DEV = 2
MAX_BARS = 2
DEV_WORDS = 3 + 6 * MAX_BARS
CFG_IOPORT_ID = 0
# uno-ctl 1.6 (docs/GUEST_TIME.md): the machine's RTC, read once by the manager for the service VM's clock
RTC_IOPORT_ID = 1
# The stand's device: QEMU virtio-blk-pci with MSI-X at host 00:07.0 on q35, the same as the static P1/P2
# stand (p1/meta.py, p1/msix.h): BAR4 (registers, 16 KiB) at 0xFEBFC000 goes to the guest at GPA 0x40070000;
# BAR1 (MSI-X table and PBA, 4 KiB) at 0xFEBC4000 goes to the VMM only, at 0x30000000. IOMMU domain 1.
PT_DOMAIN = 1
PT_BARS = [  # index, paddr, size_bits, address in the VM (GPA, or the VMM's vaddr for MSI-X), MSI-X
    (4, 0xFEBF_C000, 14, 0x4007_0000, 0),
    (1, 0xFEBC_4000, 12, 0x3000_0000, 1),
]

# Where the uno-ctl pages are mapped (manager: requests read-only, responses read-write).
CTL_REQ_VADDR = 0x3000_0000
CTL_RSP_VADDR = 0x3000_1000
# Test stand only: the controller's clock-hold word (manager: read-only).
CTL_CLK_VADDR = 0x3000_2000
# Gap 1.1 on hardware (--hw-fb, manager/sys/ctl_hw.c M1HW_FB_VADDR): the framebuffer in the controller; the
# test server's is 1024x768, pitch 4096 (docs/HW_ACCEPT.md §2). The controller's I/O port ids of the reset.
HW_FB_VADDR = 0x4000_0000
HW_FB_SIZE = 4096 * 768
# --hw-fb dynamic (docs/USB_BOOT.md §2): a 16 MiB window of 2 MiB frames at the placeholder address the capDL
# initialiser's patch knows (manager/patches/rust-sel4/0001-capdl-fb-window.patch, UNO_FB_WINDOW_PADDR); at boot the
# frames go where the boot loader's framebuffer is. The geometry reaches the PD in hw_fbinfo: a page the Microkit
# tool prefills with the bootinfo's framebuffer chunk (prefill_bootinfo="x86_framebuffer"), mapped read-only.
HW_FB_WINDOW_PADDR = 0xfa00_0000
HW_FB_WINDOW_SIZE = 16 << 20
HW_FB_WINDOW_PAGE = 2 << 20
# the placeholder range the initialiser moves (0001-capdl-fb-window.patch UNO_FB_WINDOW_SIZE): the largest window, v-live's;
# no other region may have its physical address in it
HW_FB_WINDOW_RANGE = 64 << 20
HW_FBINFO_VADDR = 0x3600_0000
HW_IOPORT_CF9_ID = 2
HW_IOPORT_KBD_ID = 3
# Stand 64 on hardware (manager/sys/mgr_hw.c M1HW_FB_VADDR): the framebuffer in the manager, below its uno-ctl
# windows' 0x3000_0000 is its ELF; the cells' frames it maps at run time are far above (SCRATCH, backend.rs)
HW_FB_MGR_VADDR = 0x3800_0000
# the chipset watchdog (docs/TCO_WATCHDOG.md, --tco): I/O port id of its 32 ports, and for version 2 where the
# manager maps the page RCBA + 0x3000 (GCS, the NO_REBOOT bit, at +0x410)
TCO_IOPORT_ID = 4
# 0xCF8 for the watchdog's chipset check when there is no PCI pass-through (which has CFG_IOPORT_ID): sdfgen
# keeps one id space per PD for channels and I/O ports, and uno-ctl's channel already holds 0
TCO_CFG_IOPORT_ID = 5
TCO_GCS_VADDR = 0x3700_0000
# The model's uno-ctl rate limit (vm_model::Config::new): requests/s, burst, refusals before the mute.
MODEL_CTL_RATE = (20000, 2000, 64)
# 2.2, the service VM (a cell of the manager: nothing of it in the SDF).
TEST_SVM = 64
# NVMe (docs/NVME_STAND.md): sDDF's NVMe driver (drivers/blk/nvme + m1v/patches/sddf) as the PD blk_driver, the
# manager its only client, in the place of sDDF's blk virtualiser (which wants a GPT; the installer wants the raw
# disk): one request/response queue pair and the storage_info page between them, and a data window of the manager's
# whose physical address the manager puts into io_or_offset. The driver's own memory (admin and I/O queues, the
# identify buffers, the PRP lists) and the controller's BAR0 go to it in .device_resources; its PCI configuration
# access is I/O ports 0xCF8 and 0xCFC (nvme.h: NVME_PCI_CONFIG_{ADDR,DATA}_IOPORT_ID 1 and 2).
TEST_NVME = 512
TEST_INSTALL = 1024
TEST_AB = 2048  # docs/AB_STAND.md: the manager's A/B flow; the reset port is the manager's
AB_RESET_IOPORT_ID = 6
AB_RESET_PORT = 0x64
# where the driver sees its memory (its ELF is low; nvme.h's own build-time addresses are the same)
NVME_BAR0_VADDR = 0x2000_0000
NVME_BAR0_SIZE = 0x4000
NVME_DMA_VADDR = 0x2010_0000
NVME_PRP_VADDR = 0x2020_0000
NVME_Q_VADDR = 0x2030_0000
# the driver's DMA memory: fixed physical addresses, above the manager's untypeds (QEMU -m 2G: RAM to 0x8000_0000).
# Not at the very top of RAM: seL4 puts the rootserver's objects at the end of the largest free region, and under
# OVMF (RAM to 0x7f01_1000) they covered 0x7E00_0000.. — the capDL initializer could not satisfy the constraint (26.11)
NVME_DMA_PADDR = 0x6E00_0000
NVME_PRP_PADDR = 0x6E10_0000
NVME_DATA_PADDR = 0x6E20_0000
# regions in .device_resources, in nvme.h's NVME_RES_* order: name, driver vaddr, size, paddr
NVME_REGIONS = [
    ("nvme_admin_sq", NVME_DMA_VADDR, 0x1000, NVME_DMA_PADDR),
    ("nvme_admin_cq", NVME_DMA_VADDR + 0x1000, 0x1000, NVME_DMA_PADDR + 0x1000),
    ("nvme_io_sq", NVME_DMA_VADDR + 0x2000, 0x1000, NVME_DMA_PADDR + 0x2000),
    ("nvme_io_cq", NVME_DMA_VADDR + 0x3000, 0x1000, NVME_DMA_PADDR + 0x3000),
    ("nvme_identify", NVME_DMA_VADDR + 0x4000, 0x2000, NVME_DMA_PADDR + 0x4000),
    ("nvme_prp_list", NVME_PRP_VADDR, 0x80000, NVME_PRP_PADDR),
]
NVME_IRQ_ID = 17  # the driver's channel of the INTx (nvme.h NVME_IRQ)
NVME_IRQ_VECTOR = 11  # the IRQ's vector argument: the I/O APIC pin's, or (--nvme-irq msi) the MSI's; CPU vector 0x30 + it
# --pci-window nvme (docs/PCI_WINDOW.md): BAR0 is a window of NVME_BAR0_SIZE at the NVMe class's placeholder address
# (manager/patches/rust-sel4/0002-capdl-pci-window.patch UNO_PCI_WINDOWS), which the capDL initialiser moves to the
# BAR0 of the first NVMe controller it finds; the driver (built with NVME_PCI_DEV=0xFF, m1.mk M1_NVME_DEV=any) finds
# the same device and checks the registers. One image for any laptop; with MSI no I/O APIC pin to know either.
PCI_WINDOW_PLACEHOLDER = {"nvme": 0xF9C0_0000}
# the queues between the manager and the driver (sddf/blk/queue.h: 16 + 32 n and 8 + 12 n bytes) and the data window
BLK_QUEUE_CAP = 1024
BLK_INFO_SIZE = 0x1000
BLK_REQ_SIZE = 0x10000
BLK_RESP_SIZE = 0x10000
BLK_DATA_SIZE = 0x20_0000
# in the manager (its ELF is low, uno-ctl at 0x3000_0000, the hardware framebuffer at 0x3800_0000)
BLK_INFO_VADDR = 0x3400_0000
BLK_REQ_VADDR = 0x3401_0000
BLK_RESP_VADDR = 0x3402_0000
BLK_DATA_VADDR = 0x3420_0000
# The tests that add the controller PD: 4 uno-ctl, 8 M2, 16 B3, 32 C5, 128 PAUSE.
CONTROLLER_TESTS = 4 | 8 | 16 | 32 | 128
# USB network (--usb-xhci, docs/USBNET.md §6): the PD «usb» = A's xHCI host (usb/xhci.c) + the USB Ethernet class
# driver (usbnet/), as in the X1 USB-net stand (usbnet/stand/meta.py). Step 1 (26.11): link-only — no net broker in
# M1 yet, the PD brings the adapter up and logs/publishes link + MAC. Addresses in the PD as in that stand; the xHCI
# DMA memory is a fixed physical region in the RAM band, after NVMe's (RAM_BAND below).
USB_VADDR_XHCI = 0x6000_0000
XHCI_MMIO_SIZE = 0x4000
USB_VADDR_STATUS = 0x6400_0000
USB_VADDR_DMA = 0x6500_0000
USB_VADDR_KBD_RING = 0x6410_0000    # --keys: usb/kbd_ring.h to the PD keys (after the status page at 0x6400_0000)
USB_VADDR_FILES = 0x6420_0000       # --files-broker: the UFL1 ring (usb/files_ring.h) to Spark's broker, 4 KiB + 4 MiB
FILES_RING_SIZE = 0x40_1000
BK_FILES_VADDR = 0x3400_0000        # ... in the broker (setvar bk_files_base; Spark's own stand maps it there too)
BK_FILES_CH = 6                     # the broker's end of the files channel (BK_FILES_CH in Spark's ufl1.h)
XHCI_DMA_PADDR = 0x6F00_0000
XHCI_DMA_SIZE = 0x10_0000
USB_IRQ_CH = 16
USB_CFG_IOPORT_ID = 2
USB_IOAPIC_VECTOR = 12
USB_TICK_NS = 100_000_000
USB_POLICY = {"ecm": 0, "rndis": 1}
# --spark-broker (docs/USBNET.md §6, step 2): the sDDF net system over the usb PD (virt rx/tx, a copier) with Spark's
# broker PD as its client (../spark/cell-system/broker/), plus the sDDF serial system the broker prints through.
USB_VADDR_RX_DMA = 0x6200_0000      # sDDF net RX data the driver writes frames into (usbnet/stand/meta.py)
USB_VADDR_TX_DATA = 0x6100_0000     # the broker's TX data region, mapped into the usb PD after render
USBNET_RX_DMA_PADDR = 0x6F10_0000   # right after the xHCI host's DMA region
USBNET_RX_DMA_SIZE = 0x10_0000
SERIAL_IOPORT_ID = 0                # the sDDF pc99 serial driver's I/O port id (COM1) and I/O APIC vector
SERIAL_IOAPIC_VECTOR = 13
BK_RING = 0x1000 + 0x200000         # ../spark/crates/spark-bmsg: 4 KiB of positions, 2 MiB of data
BK_HEAP_SIZE = 0x40_0000            # the broker's heap (setvar bk_heap_size: any size); 32 MiB left no second 2^29 untyped for the manager
BK_SNAP_SIZE = 0x40_0000            # BK_SNAP_SIZE in ../spark/cell-system/broker/broker.c
# The broker's regions at fixed physical addresses after the USB DMA regions, in the RAM band: sdfgen-placed ones land
# low and push the image past 512 MiB, and the manager loses its second 2^29 untyped («Out of untypeds» at boot, 26.11).
BK_IN_PADDR = 0x6F20_0000
BK_OUT_PADDR = 0x6F50_0000
BK_HEAP_PADDR = 0x6F80_0000
BK_SNAP_PADDR = 0x6FC0_0000
# v-live (--live, docs/V_LIVE.md): the whole screen is the broker's. The framebuffer window (64 MiB: 2880x1800 and 4K
# screens fit) at bk_fb_base, the bootinfo's framebuffer chunk at bk_fbinfo (--live 2, Spark's BK_SCREEN=2); for
# BK_SCREEN=1 (QEMU's bochs-display registers at bk_fb_regs+0x500) a page of RAM takes the VBE writes instead
LIVE_FB_WINDOW_SIZE = 64 << 20
BK_FB_VADDR = 0x6100_0000
BK_FB_REGS_VADDR = 0x6001_0000
BK_FBINFO_VADDR = 0x6002_0000
TX_DATA_MR_BROKER = "generic/net/tx/data/client/broker"  # sdfgen's name for the client's TX data region
# --nic (docs/V_LIVE.md §5): several network drivers behind the multiplexer PD «netmux» (nic/netmux.c), which is the
# sDDF net system's driver; the usb PD and the PD «nic» (the laptop's own Ethernet: nic/nic_pd.c, the drivers of
# nic/nic_drv.h) are its ports (nic/netport.h): per port the four sDDF queues, one channel, one page. The PD nic owns
# 0xCF8 (the usb PD goes through the PCI window without it); its registers through the Ethernet class's window
# (0002-capdl-pci-window.patch "nic": 02:00:00 at the first memory BAR), its descriptor rings in the RAM band.
NIC_DRIVERS = {"e1000e": 1, "r8169": 2}     # nic_config_t.drivers bits (nic/nic_config.h)
NIC_WINDOW_PLACEHOLDER = 0xF980_0000        # between the xHCI's (0xF940_0000) and the NVMe's (0xF9C0_0000) ranges
NIC_WINDOW_SIZE = 0x2_0000                  # 128 KiB: Intel e1000e's BAR0 (Realtek 8111's BAR2 is 4 KiB)
NIC_DMA_PADDR = 0x6E50_0000                 # after the installer keyboard's DMA (0x6E40_0000 + 1 MiB), under sdfgen's
NIC_DMA_SIZE = 0x1_0000                     # TX data (0x6EF0_0000 down): 256 + 256 descriptors of 16 bytes and room
NIC_VADDR_REGS = 0x6000_0000
NIC_VADDR_DMA = 0x6500_0000
NIC_CFG_IOPORT_ID = 1
NIC_IRQ_ID = 16
NIC_IRQ_VECTOR = 15                         # the MSI: CPU vector 0x30 + 15 = 0x3f (NVMe 11, USB 12, COM1 13, keys 14)
NIC_MSI_HANDLE = 1
NETMUX_PORT_BUFS = 512                      # each port queue's capacity: at least the virtualisers' (asserted below)
NETMUX_QUEUE_SIZE = 0x3000                  # 8 + 16 x 512 bytes (sddf/network/queue.h), in pages
NETMUX_VADDR_PORTS = 0x7000_0000            # in netmux: port i at + i x 1 MiB (rx free, rx active, tx free, tx active, page)
NETMUX_VADDR_LINK = 0x7080_0000             # in netmux: the clients' link page (uno_netlink_t; no client maps it in v2)
PORT_VADDR = 0x6700_0000                    # in a port PD: its four queues and its page, the same offsets
PORT_OFFSETS = (0x0, 0x3000, 0x6000, 0x9000, 0xC000)
# --kbd (docs/INSTALLER_KEYBOARD.md): the installer's keyboard, the PD «kbd» = A's xHCI host + the HID boot keyboard
# (usb/kbd_pd.c) next to the NVMe driver. The driver owns 0xCF8 (Microkit gives a port to one PD), so this PD reads no
# PCI configuration at all: BAR0 through the PCI window (the capDL initialiser finds the first xHCI by class), no
# interrupt (the PD polls the event ring from its timer). Its DMA memory right after NVMe's regions (0x6E40_0000);
# key presses reach the manager through one page (usb/kbd_ring.h) and a channel.
KBD_DMA_PADDR = 0x6E40_0000
KBD_DMA_SIZE = 0x10_0000
KBD_VADDR_RING = 0x6400_0000
KBD_RING_VADDR = 0x3500_0000   # in the manager (free between blk at 0x3400_0000 and hw_fbinfo at 0x3600_0000)
KBD_RING_SIZE = 0x1000
# The RAM band (manager/sys/ram_band.txt, docs/PCI_WINDOW.md "The RAM band"): every region at a fixed physical address
# that is memory, not a device (DMA buffers, the broker's rings), lies in [RAM_BAND[0], RAM_BAND[1]). Firmware may reserve
# what lies just under 2 GiB: OVMF with SMM (Secure Boot) keeps 0x7C00_0000..0x8000_0000 for TSEG, and the kernel hands
# such addresses out as device memory without a word - the xHCI's DMA there stopped the controller (HCE, 26.11). The
# capDL initialiser (0003-capdl-ram-band.patch) and the loader refuse to start when a page of the band is not RAM;
# scripts/m1/ram_band_check.py keeps their copies of the band equal to this file.
RAM_BAND = tuple(int(x, 0) for x in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ram_band.txt")).read().split()[:2])
DEVICE_MRS = ("hw_fb", "nvme_bar0", "tco_rcba_gcs")   # and every «*_regs»: device registers, not RAM


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sddf", required=True)
    ap.add_argument("--board", required=True, choices=[b.name for b in BOARDS])
    ap.add_argument("--output", required=True)
    ap.add_argument("--sdf", required=True)
    ap.add_argument("--cnode-bits", type=int, default=16)
    ap.add_argument("--untyped", default="29,29", help="comma-separated size_bits of the manager's untypeds")
    ap.add_argument("--tests", type=lambda s: int(s, 0), default=7,
                    help="1 cells, 2 VM cells, 4 uno-ctl, 8 M2: SET_VCPUS on a guest with several vCPUs, "
                         "16 B3: SET_MEM_MAX on guests with virtio-mem, 32 C5: snapshot/restore cycles, "
                         "128 PAUSE/RESUME of a running guest (4, 8, 16, 32 and 128 add the controller PD), "
                         "64 the service VM as the uno-ctl client (not with 4, 8, 16, 32, 128)")
    ap.add_argument("--m2", default="4,100",
                    help="M2 controller script: vCPUs possible, up/down cycles")
    ap.add_argument("--b3", default="0,512,2048,10",
                    help="B3 controller script: 0 = the checks (growth, shrink, refusals, a stubborn guest, a guest "
                         "without the driver, cycles) / 1 = timings, boot MiB, possible MiB, cycles")
    ap.add_argument("--c5", type=int, default=20, help="C5 controller script: snapshot/destroy/restore cycles")
    ap.add_argument("--pause", type=int, default=300, help="PAUSE controller script: PAUSE/RESUME cycles")
    ap.add_argument("--churn", type=int, default=1000, help="create/destroy cycles with one cell")
    ap.add_argument("--churn-wide", default="20x50", help="CYCLESxCELLS: cycles with CELLS cells at once")
    ap.add_argument("--ctl", default="300,20000,20000,1",
                    help="controller script: churn cycles, garbage requests, flood notifications, 1 = also boot a VM")
    ap.add_argument("--pt-dev", default="", help="P2: a PCI device (bus:dev.fn) the manager may give to VMs")
    ap.add_argument("--pt-bars", default="",
                    help="P3: BARs of --pt-dev as index:paddr:size_bits:addr:msix,... (default: the P2 stand's)")
    ap.add_argument("--pt-domain", type=int, default=PT_DOMAIN, help="IOMMU domain of --pt-dev")
    ap.add_argument("--pt-test", type=int, default=0, help="P2 stand: ring a killed VM's device once after its IOMMU domain is gone")
    ap.add_argument("--ctl-rate", default="2000,500,8",
                    help="uno-ctl rate limit of the stand: requests/s, burst, refusals in a row before the mute "
                         "(0,0,0: the model's 20000, 2000, 64, which a controller under emulation cannot reach)")
    ap.add_argument("--hw-fb", default="", help="gap 1.1 on hardware: physical address of the framebuffer, mapped "
                    "uncached into the controller at HW_FB_VADDR (with --hw-fb-size); 'dynamic': a 16 MiB window the "
                    "initialiser puts at the boot loader's framebuffer, geometry from the bootinfo (hw_fbinfo)")
    ap.add_argument("--hw-fb-size", type=lambda s: int(s, 0), default=HW_FB_SIZE, help="bytes (pitch x height)")
    ap.add_argument("--pci-window", action="append", default=[], choices=list(PCI_WINDOW_PLACEHOLDER),
                    help="map this device's BAR0 through a window the capDL initialiser moves to the first device of "
                         "the class (docs/PCI_WINDOW.md); --nvme-bar0 is then ignored")
    ap.add_argument("--nvme-irq", default="ioapic", choices=["ioapic", "msi"],
                    help="the NVMe driver's interrupt: the I/O APIC pin --nvme-pin, or the device's MSI (no pin to know)")
    ap.add_argument("--hw-reset", action="store_true", help="the controller gets the I/O ports 0xCF9 and 0x64")
    ap.add_argument("--nvme-dev", type=int, default=4, help="NVMe (--tests with 512): PCI device number on bus 0")
    ap.add_argument("--nvme-pin", type=int, default=11, help="NVMe: I/O APIC pin of the controller's INTx")
    ap.add_argument("--nvme-bar0", type=lambda s: int(s, 0), default=0xFEBE_0000,
                    help="NVMe: physical address of the controller's BAR0 (what the firmware assigned)")
    ap.add_argument("--ab-stable-s", type=int, default=120, help="A/B (--tests with 2048): seconds of stable serving before healthy")
    ap.add_argument("--ab-link-s", type=int, default=0, help="A/B: seconds a pending slot waits for the gateway link before a reset; 0 (the product, until the broker->manager channel exists): no link required")
    ap.add_argument("--ab-link", type=int, default=1, choices=(0, 1), help="A/B stand stub of the gateway link: 1 confirmed, 0 never")
    ap.add_argument("--tco", default="", metavar="BASE:VER[:RCBA]",
                    help="the chipset watchdog (docs/TCO_WATCHDOG.md): TCO I/O base, generation 2 (ICH9/QEMU q35, "
                         "C610: also RCBA, the GCS page is mapped) or 6 (Cannon Lake PCH and later); empty: none")
    ap.add_argument("--tco-boot-s", type=int, default=300, help="seconds to a reset, armed at the manager's start")
    ap.add_argument("--tco-run-s", type=int, default=60, help="seconds to a reset without a reload while serving")
    ap.add_argument("--tco-stop-s", type=int, default=0,
                    help="test builds: stop reloading after this many seconds of serving, to prove the reset (0: never)")
    ap.add_argument("--usb-xhci", default="", metavar="BDF:BAR0:PIN",
                    help="USB network (docs/USBNET.md §6): the xHCI controller's PCI address, BAR0 physical address and "
                         "I/O APIC pin, e.g. 00:05.0:0xfebfc000:10 (QEMU pc, -device qemu-xhci,addr=0x5.0); or any:pci:none: "
                         "the first xHCI through the PCI window, no interrupt (polled), no 0xCF8 for the PD (it may be "
                         "the NVMe driver's: the laptop image's way, docs/PCI_WINDOW.md); empty: none")
    ap.add_argument("--usb-policy", default="ecm", choices=sorted(USB_POLICY), help="USB network: which function of a "
                    "device with both to take (QEMU usb-net has CDC-ECM and RNDIS)")
    ap.add_argument("--spark-broker", action="store_true", help="USB network: the sDDF net system over the usb PD with "
                    "Spark's broker PD (broker.elf) as its client, and the sDDF serial system for its console")
    ap.add_argument("--kbd", action="store_true", help="the installer's keyboard (docs/INSTALLER_KEYBOARD.md): the PD kbd "
                    "(xHCI by the PCI window, polled, HID boot keyboard) and its ring to the manager; with --tests 1024")
    ap.add_argument("--keys", action="store_true", help="the PD keys (docs/KBD_CHAT.md): the i8042 and, with "
                    "--usb-xhci, USB keyboards in the usb PD, to text for the broker; KEYS|line: on the console")
    ap.add_argument("--keys-broker", action="store_true", help="--keys: map the text page into the broker "
                    "(setvar bk_kbd_base: the broker.elf must define it) and give it a channel")
    ap.add_argument("--live", type=int, default=0, choices=(0, 1, 2),
                    help="v-live (docs/V_LIVE.md): no tests, the broker draws the whole screen (--hw-fb dynamic); 1: Spark's "
                    "BK_SCREEN=1 broker (a RAM page for its VBE registers), 2: BK_SCREEN=2 (bk_fbinfo)")
    ap.add_argument("--nic", default="", help="--spark-broker: the laptop's own Ethernet and the multiplexer netmux "
                    "(docs/V_LIVE.md §5): the PCI Ethernet drivers linked into the PD nic, e.g. e1000e or e1000e,r8169; "
                    "empty: no multiplexer, the usb PD is the net driver as before")
    ap.add_argument("--usb-mac", default="", help="USB network: the broker's MAC (the adapter's: the QEMU usb-net mac=)")
    ap.add_argument("--files-broker", action="store_true", help="--files: the UFL1 ring (usb/files_ring.h) shared with the "
                    "broker (its broker.elf must define bk_files_base) and the channel usb<->broker (broker end 6)")
    ap.add_argument("--files", default="", metavar="GUID", help="the stick's UNO-FILES partition (docs/V4_USB_FILES.md): "
                    "its unique GUID (hw/mkusb.sh sgdisk -u 2:GUID, UNO_FILES_GUID of variant.conf) into the usb PD's "
                    ".usb_files_config, so the LBA guard arms on that partition alone; needs --usb-xhci")
    a = ap.parse_args()
    board = next(b for b in BOARDS if b.name == a.board)
    untyped = [int(x) for x in a.untyped.split(",") if x]
    assert 1 <= len(untyped) <= MAX_UNTYPED

    # paddr_top: where sdfgen puts the DMA regions it allocates itself (none in the base M1). With the Spark broker the net
    # system's TX data region is one: below 0x5000_0000 it lands on 0x4ff0_0000, inside the second 2^29 block the manager
    # needs whole (--untyped 29,29) - «Out of untypeds» at boot (26.11). Under the USB DMA regions instead, in the RAM band.
    sdf = SystemDescription(board.arch, XHCI_DMA_PADDR if a.spark_broker else 0x5000_0000)
    sddf = Sddf(a.sddf)

    manager = ProtectionDomain("vm_manager", "vm_manager.elf", priority=200, stack_size=0x100000)
    pt_bdf = 0
    global PT_BARS
    if a.pt_bars:
        PT_BARS = [tuple(int(x, 0) for x in b.split(":")) for b in a.pt_bars.split(",")]
        assert 0 < len(PT_BARS) <= MAX_BARS and all(len(b) == 5 for b in PT_BARS)
    if a.pt_dev:
        bus, dev, fn = (int(x, 16) for x in a.pt_dev.replace(".", ":").split(":"))
        pt_bdf = bus << 8 | dev << 3 | fn
        # configuration mechanism #1: the manager is the only one with these ports (VMMs ask it)
        manager.add_ioport(SystemDescription.IoPort(0xCF8, 8, CFG_IOPORT_ID))
    manager.add_ioport(SystemDescription.IoPort(0x70, 2, RTC_IOPORT_ID))
    timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=254)
    timer_system = Sddf.Timer(sdf, None, timer_driver)
    timer_system.add_client(manager)
    sdf.add_pd(timer_driver)
    add_x86_hpet(sdf, timer_driver)
    sdf.add_pd(manager)

    ctl_ch = NO_CHANNEL
    controller_ch = NO_CHANNEL
    clk_vaddr = 0
    assert not (a.tests & TEST_SVM and a.tests & CONTROLLER_TESTS), "one uno-ctl window: the service VM or the controller"
    # the installer without the controller (docs/INSTALLER_KEYBOARD.md): the manager draws its screen, as on stand 64
    inst_screen = bool(a.tests & TEST_INSTALL) and not a.tests & CONTROLLER_TESTS
    if a.live:
        # v-live: the manager starts with no tests and keeps nothing of the machine but its timer and the RTC; no disk
        # (no NVMe, no A/B), no service VM, no reset or watchdog ports (0x64 is the i8042's), the screen is the broker's
        assert a.tests == 0, "--live: no tests (--tests 0)"
        assert a.spark_broker and a.usb_xhci, "--live: the broker over the USB network (--spark-broker --usb-xhci)"
        assert a.hw_fb == "dynamic", "--live: the broker's screen is the boot loader's framebuffer (--hw-fb dynamic)"
        assert not (a.hw_reset or a.tco or a.kbd or a.pt_dev or a.pci_window), \
            "--live: no reset ports, watchdog, installer keyboard, pass-through or NVMe window"
    assert not (a.hw_fb or a.hw_reset) or a.tests & (CONTROLLER_TESTS | TEST_SVM) or inst_screen or a.live, \
        "--hw-fb/--hw-reset: the controller (or, stand 64 and the installer, the manager; v-live, the broker) shows the verdict"
    assert not (inst_screen and a.hw_reset), "--hw-reset: the installer's 0xCF9 is inside the NVMe driver's 0xCF8 dword"
    hw_fb_dynamic = a.hw_fb == "dynamic"
    hw_fb_pd = None  # the PD that draws the screen (--hw-fb): hw_fbinfo is added to the rendered description below
    if (a.tests & TEST_SVM or inst_screen) and a.hw_fb:
        hw_fb_pd = manager
        if hw_fb_dynamic:
            fb = MemoryRegion(sdf, "hw_fb", HW_FB_WINDOW_SIZE, paddr=HW_FB_WINDOW_PADDR)
        else:
            assert a.hw_fb_size % 0x1000 == 0 and int(a.hw_fb, 0) % 0x1000 == 0
            fb = MemoryRegion(sdf, "hw_fb", a.hw_fb_size, paddr=int(a.hw_fb, 0))
        sdf.add_mr(fb)
        manager.add_map(Map(fb, HW_FB_MGR_VADDR, "rw", cached=False))
    if a.tests & TEST_SVM and a.hw_reset:
        manager.add_ioport(SystemDescription.IoPort(0xCF9, 1, HW_IOPORT_CF9_ID))
        manager.add_ioport(SystemDescription.IoPort(0x64, 1, HW_IOPORT_KBD_ID))
    if a.tests & CONTROLLER_TESTS:
        controller = ProtectionDomain("controller", "controller.elf", priority=150, stack_size=0x10000)
        req = MemoryRegion(sdf, "uno_ctl_req", 0x1000)
        rsp = MemoryRegion(sdf, "uno_ctl_rsp", 0x1000)
        sdf.add_mr(req)
        sdf.add_mr(rsp)
        clk = MemoryRegion(sdf, "uno_ctl_clock", 0x1000)
        sdf.add_mr(clk)
        manager.add_map(Map(clk, CTL_CLK_VADDR, "r"))
        controller.add_map(Map(clk, CTL_CLK_VADDR, "rw"))
        clk_vaddr = CTL_CLK_VADDR
        manager.add_map(Map(req, CTL_REQ_VADDR, "r"))
        manager.add_map(Map(rsp, CTL_RSP_VADDR, "rw"))
        controller.add_map(Map(req, CTL_REQ_VADDR, "rw"))
        controller.add_map(Map(rsp, CTL_RSP_VADDR, "r"))
        if a.hw_fb:
            hw_fb_pd = controller
            if hw_fb_dynamic:
                fb = MemoryRegion(sdf, "hw_fb", HW_FB_WINDOW_SIZE, paddr=HW_FB_WINDOW_PADDR)
            else:
                assert a.hw_fb_size % 0x1000 == 0 and int(a.hw_fb, 0) % 0x1000 == 0
                fb = MemoryRegion(sdf, "hw_fb", a.hw_fb_size, paddr=int(a.hw_fb, 0))
            sdf.add_mr(fb)
            controller.add_map(Map(fb, HW_FB_VADDR, "rw", cached=False))
        if a.hw_reset:
            controller.add_ioport(SystemDescription.IoPort(0xCF9, 1, HW_IOPORT_CF9_ID))
            controller.add_ioport(SystemDescription.IoPort(0x64, 1, HW_IOPORT_KBD_ID))
        timer_system.add_client(controller)
        sdf.add_pd(controller)
        ch = Channel(manager, controller)
        sdf.add_channel(ch)
        ctl_ch = ch.pd_a_id
        controller_ch = ch.pd_b_id

    blk_ch = NO_CHANNEL
    nvme_window = "nvme" in a.pci_window
    if a.tests & TEST_NVME:
        assert 0 < a.nvme_dev < 32 and 0 <= a.nvme_pin < 24 and a.nvme_bar0 % 0x1000 == 0
        if nvme_window:
            a.nvme_bar0 = PCI_WINDOW_PLACEHOLDER["nvme"]
        blk_driver = ProtectionDomain("blk_driver", "blk_driver.elf", priority=210, stack_size=0x10000)
        # the controller's registers (or the window's placeholder) and the driver's DMA memory
        bar0 = MemoryRegion(sdf, "nvme_bar0", NVME_BAR0_SIZE, paddr=a.nvme_bar0)
        sdf.add_mr(bar0)
        blk_driver.add_map(Map(bar0, NVME_BAR0_VADDR, "rw", cached=False))
        for name, vaddr, size, paddr in NVME_REGIONS:
            mr = MemoryRegion(sdf, name, size, paddr=paddr)
            sdf.add_mr(mr)
            blk_driver.add_map(Map(mr, vaddr, "rw", cached=False))
        if a.nvme_irq == "msi":
            # the MSI's pcidev is 00:00.0 when the device is found at boot: seL4 x86 only records it (no interrupt
            # remapping); the driver programs the vector into the device it finds (docs/PCI_WINDOW.md, the VT-d note)
            msi_bdf = (0, 0, 0) if nvme_window else (0, int(f"{a.nvme_dev:x}"), 0)  # sdfgen renders decimal, the tool reads hex
            blk_driver.add_irq(SystemDescription.IrqMsi(*msi_bdf, vector=NVME_IRQ_VECTOR, handle=0, id=NVME_IRQ_ID))
        else:
            blk_driver.add_irq(IrqIoapic(ioapic_id=0, pin=a.nvme_pin, vector=NVME_IRQ_VECTOR, id=NVME_IRQ_ID,
                                         trigger=IrqIoapic.Trigger.LEVEL, polarity=IrqIoapic.Polarity.ACTIVELOW))
        blk_driver.add_ioport(SystemDescription.IoPort(0xCF8, 4, 1))
        blk_driver.add_ioport(SystemDescription.IoPort(0xCFC, 4, 2))
        # the sDDF block queues: manager <-> driver, and the manager's data window (DMA: a fixed physical address)
        info = MemoryRegion(sdf, "blk_info", BLK_INFO_SIZE)
        req = MemoryRegion(sdf, "blk_req", BLK_REQ_SIZE)
        rsp = MemoryRegion(sdf, "blk_resp", BLK_RESP_SIZE)
        data = MemoryRegion(sdf, "blk_data", BLK_DATA_SIZE, paddr=NVME_DATA_PADDR)
        for mr in (info, req, rsp, data):
            sdf.add_mr(mr)
        assert 16 + 32 * BLK_QUEUE_CAP <= BLK_REQ_SIZE and 8 + 12 * BLK_QUEUE_CAP <= BLK_RESP_SIZE
        blk_driver.add_map(Map(info, NVME_Q_VADDR, "rw"))
        blk_driver.add_map(Map(req, NVME_Q_VADDR + 0x1_0000, "rw"))
        blk_driver.add_map(Map(rsp, NVME_Q_VADDR + 0x2_0000, "rw"))
        manager.add_map(Map(info, BLK_INFO_VADDR, "r"))
        manager.add_map(Map(req, BLK_REQ_VADDR, "rw"))
        manager.add_map(Map(rsp, BLK_RESP_VADDR, "rw"))
        manager.add_map(Map(data, BLK_DATA_VADDR, "rw"))
        timer_system.add_client(blk_driver)
        sdf.add_pd(blk_driver)
        ch = Channel(manager, blk_driver)
        sdf.add_channel(ch)
        blk_ch = ch.pd_a_id
        blk_driver_ch = ch.pd_b_id
        assert blk_driver_ch != NVME_IRQ_ID
    ab = [a.ab_stable_s, a.ab_link_s, a.ab_link, NO_CHANNEL, 0]
    if a.tests & TEST_AB:
        assert a.tests & TEST_NVME, "--tests 2048 (A/B) needs 512 (the NVMe driver)"
        assert 1 <= a.ab_stable_s <= 3600 and 0 <= a.ab_link_s <= 3600
        # the manager resets the machine itself (docs/AB_SLOTS.md §4). The reset control 0xCF9 lies in the NVMe
        # driver's 0xCF8 dword (its PCI configuration address port) and Microkit gives one port to one PD, so the
        # manager pulses the keyboard controller's reset line (0x64 <- 0xFE) instead; QEMU `pc` and PC chipsets
        # honour both. 0xCF9 comes back once the driver asks the manager for its configuration space (as VMMs do).
        manager.add_ioport(SystemDescription.IoPort(AB_RESET_PORT, 1, AB_RESET_IOPORT_ID))
        ab[3], ab[4] = AB_RESET_IOPORT_ID, AB_RESET_PORT
    tco = [NO_CHANNEL, 0, 0, 0, a.tco_boot_s, a.tco_run_s, a.tco_stop_s, 0]
    if a.tco:
        f = [int(x, 0) for x in a.tco.split(":")]
        assert len(f) in (2, 3) and f[1] in (2, 6), "--tco BASE:2:RCBA or BASE:6"
        base, ver = f[0], f[1]
        assert base and base % 0x20 == 0 and base + 0x20 <= 0x10000, "--tco: base 32-aligned below 64 Ki"
        assert 5 <= a.tco_boot_s <= 1200 and 5 <= a.tco_run_s <= 1200 and 0 <= a.tco_stop_s <= 86400
        manager.add_ioport(SystemDescription.IoPort(base, 0x20, TCO_IOPORT_ID))
        if not pt_bdf:
            # the manager checks the chipset's own PMBASE/RCBA (TCOBASE) before arming (watchdog.rs)
            manager.add_ioport(SystemDescription.IoPort(0xCF8, 8, TCO_CFG_IOPORT_ID))
        gcs, rcba_pa = 0, 0
        if ver == 2:
            assert len(f) == 3 and f[2] and f[2] % 0x4000 == 0 and f[2] <= 0xffffc000, "--tco BASE:2:RCBA (RCBA 16 KiB aligned, below 4 Gi)"
            rcba_pa = f[2]
            rcba = MemoryRegion(sdf, "tco_rcba_gcs", 0x1000, paddr=f[2] + 0x3000)
            sdf.add_mr(rcba)
            manager.add_map(Map(rcba, TCO_GCS_VADDR, "rw", cached=False))
            gcs = TCO_GCS_VADDR
        else:
            assert len(f) == 2, "--tco BASE:6 (no RCBA)"
        tco = [TCO_IOPORT_ID, base, ver, gcs, a.tco_boot_s, a.tco_run_s, a.tco_stop_s, rcba_pa]

    usb_drv_config = None
    if a.usb_xhci:
        bdf, bar, pin = a.usb_xhci.rsplit(":", 2)
        usb_window = bar == "pci"
        if usb_window:
            # docs/USBNET.md §6: the window and polling, no configuration space (the initialiser enables the device)
            assert bdf == "any" and pin == "none", "--usb-xhci through the PCI window: any:pci:none"
            bar, irq = 0, "none"
        else:
            bar, pin = int(bar, 0), int(pin, 0)
            assert bar % 0x1000 == 0 and 0 <= pin < 24
            irq = f"ioapic:{pin}"
            assert not (a.tests & TEST_NVME), ("--usb-xhci BDF:BAR0:PIN with NVMe: both want the PCI configuration ports "
                                               "0xCF8 (USBNET.md §6); next to NVMe use --usb-xhci any:pci:none")
        spec = importlib.util.spec_from_file_location(
            "usb_meta", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "usb", "meta.py"))
        usb_meta = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(usb_meta)
        usb = ProtectionDomain("usb", "usbnet_driver.elf", priority=101, stack_size=0x4000)
        status = MemoryRegion(sdf, "usbnet_status", 0x1000)
        sdf.add_mr(status)
        usb.add_map(Map(status, USB_VADDR_STATUS, "rw"))
        timer_system.add_client(usb)
        sdf.add_pd(usb)
        usb_drv_config = usb_meta.add_usb_host(sdf, usb, bar=bar, bdf=bdf, irq=irq, mmio_size=XHCI_MMIO_SIZE,
                                               mmio_vaddr=USB_VADDR_XHCI, dma_paddr=XHCI_DMA_PADDR, dma_size=XHCI_DMA_SIZE,
                                               dma_vaddr=USB_VADDR_DMA, irq_ch=USB_IRQ_CH, cfg_ioport_id=USB_CFG_IOPORT_ID,
                                               ioapic_vector=USB_IOAPIC_VECTOR, window="pci" if usb_window else "fixed",
                                               cfg_ioport="none" if usb_window else "own")
    kbd_ch, kbd_drv_config, kbd_mgr_ch = NO_CHANNEL, None, None
    if a.kbd:
        assert a.tests & TEST_INSTALL and a.tests & TEST_NVME, "--kbd: the installer's keyboard (--tests with 1024 and 512)"
        assert not a.usb_xhci, "--kbd with --usb-xhci: one xHCI window, one host"
        spec = importlib.util.spec_from_file_location(
            "usb_meta", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "usb", "meta.py"))
        usb_meta = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(usb_meta)
        kbd = ProtectionDomain("kbd", "kbd_pd.elf", priority=101, stack_size=0x4000)
        timer_system.add_client(kbd)
        sdf.add_pd(kbd)
        kbd_drv_config = usb_meta.add_usb_host(sdf, kbd, bdf="any", window="pci", irq="none", cfg_ioport="none",
                                               mmio_size=XHCI_MMIO_SIZE, mmio_vaddr=USB_VADDR_XHCI, dma_paddr=KBD_DMA_PADDR,
                                               dma_size=KBD_DMA_SIZE, dma_vaddr=USB_VADDR_DMA, irq_ch=USB_IRQ_CH)
        ring = MemoryRegion(sdf, "kbd_ring", KBD_RING_SIZE)
        sdf.add_mr(ring)
        kbd.add_map(Map(ring, KBD_VADDR_RING, "rw"))
        manager.add_map(Map(ring, KBD_RING_VADDR, "rw"))
        ch = Channel(manager, kbd)
        sdf.add_channel(ch)
        kbd_ch, kbd_mgr_ch = ch.pd_a_id, ch.pd_b_id
    broker = None
    nic_drivers = [d for d in a.nic.split(",") if d]
    assert all(d in NIC_DRIVERS for d in nic_drivers), f"--nic: drivers are {', '.join(NIC_DRIVERS)}"
    assert not nic_drivers or (a.spark_broker and a.usb_xhci and usb_window and a.usb_mac), \
        "--nic: with --spark-broker over --usb-xhci any:pci:none and --usb-mac (the broker's MAC for the filters)"
    netmux_ports = []
    if a.spark_broker:
        assert a.usb_xhci, "--spark-broker needs the USB network (--usb-xhci): the broker is its client"
        # the broker's console: sDDF's pc99 serial driver on COM1 (the same port the kernel's debug output uses)
        serial_driver = ProtectionDomain("serial_driver", "serial_driver.elf", priority=200)
        serial_virt_tx = ProtectionDomain("serial_virt_tx", "serial_virt_tx.elf", priority=199)
        serial_system = Sddf.Serial(sdf, None, serial_driver, serial_virt_tx, enable_color=False)
        serial_driver.add_ioport(SystemDescription.IoPort(0x3F8, 8, SERIAL_IOPORT_ID))
        serial_driver.add_irq(IrqIoapic(0, 4, SERIAL_IOAPIC_VECTOR, id=1))
        # the net system: the usb PD is the driver (usbnet/stand/meta.py), the broker its only client, through a copier
        net_virt_tx = ProtectionDomain("net_virt_tx", "network_virt_tx.elf", priority=100, budget=20000)
        net_virt_rx = ProtectionDomain("net_virt_rx", "network_virt_rx.elf", priority=99)
        rx_dma = MemoryRegion(sdf, "usbnet_rx_dma", USBNET_RX_DMA_SIZE, paddr=USBNET_RX_DMA_PADDR)
        sdf.add_mr(rx_dma)
        usb.add_map(Map(rx_dma, USB_VADDR_RX_DMA, "rw"))
        net_driver = usb
        if nic_drivers:
            # docs/V_LIVE.md §5: the multiplexer is the net system's driver, the usb PD and the PD nic its ports. The
            # maps are added before the systems connect: sdfgen places its own after the highest one in a PD.
            netmux = ProtectionDomain("netmux", "netmux.elf", priority=102, budget=20000)
            nic = ProtectionDomain("nic", "nic_pd.elf", priority=103, stack_size=0x4000)
            win = MemoryRegion(sdf, "nic_regs", NIC_WINDOW_SIZE, paddr=NIC_WINDOW_PLACEHOLDER)
            dma = MemoryRegion(sdf, "nic_dma", NIC_DMA_SIZE, paddr=NIC_DMA_PADDR)
            for mr in (win, dma):
                sdf.add_mr(mr)
            nic.add_map(Map(win, NIC_VADDR_REGS, "rw", cached=False))
            nic.add_map(Map(dma, NIC_VADDR_DMA, "rw", cached=False))
            nic.add_ioport(SystemDescription.IoPort(0xCF8, 8, NIC_CFG_IOPORT_ID))
            # the MSI's pcidev 00:00.0 as NVMe's through its window: seL4 x86 only records it; nic_pd.c programs the vector
            nic.add_irq(SystemDescription.IrqMsi(0, 0, 0, vector=NIC_IRQ_VECTOR, handle=NIC_MSI_HANDLE, id=NIC_IRQ_ID))
            timer_system.add_client(nic)
            for pd in (netmux, nic):
                sdf.add_pd(pd)
            for i, (pname, pd) in enumerate((("usb", usb), ("nic", nic))):
                mrs = [MemoryRegion(sdf, f"netport/{pname}/{q}", NETMUX_QUEUE_SIZE)
                       for q in ("rx_free", "rx_active", "tx_free", "tx_active")]
                mrs.append(MemoryRegion(sdf, f"netport/{pname}/page", 0x1000))
                for mr, off in zip(mrs, PORT_OFFSETS):
                    sdf.add_mr(mr)
                    netmux.add_map(Map(mr, NETMUX_VADDR_PORTS + i * 0x10_0000 + off, "rw"))
                    pd.add_map(Map(mr, PORT_VADDR + off, "rw"))
                ch = Channel(netmux, pd)
                sdf.add_channel(ch)
                netmux_ports.append((pname, pd, ch.pd_a_id, ch.pd_b_id))
            link = MemoryRegion(sdf, "netmux_link", 0x1000)
            sdf.add_mr(link)
            netmux.add_map(Map(link, NETMUX_VADDR_LINK, "rw"))
            net_driver = netmux
        net_system = Sddf.Net(sdf, None, net_driver, net_virt_tx, net_virt_rx, rx_dma_mr=rx_dma)
        copier = ProtectionDomain("broker_net_copier", "network_copy.elf", priority=98, budget=20000)
        # Spark's broker (../spark/cell-system/broker/): below the virtualisers; its rings to a cell manager
        # (bk_in/bk_out) are mapped and read by nobody, as on Spark's own stand; no screen (BK_SCREEN=0: steps as
        # `step <name> ok|error N` lines on the console)
        broker = ProtectionDomain("broker", "broker.elf", priority=97, stack_size=0x10000)
        bk_in = MemoryRegion(sdf, "bk_in", BK_RING, paddr=BK_IN_PADDR)
        bk_out = MemoryRegion(sdf, "bk_out", BK_RING, paddr=BK_OUT_PADDR)
        bk_heap = MemoryRegion(sdf, "bk_heap", BK_HEAP_SIZE, paddr=BK_HEAP_PADDR)
        bk_snap = MemoryRegion(sdf, "bk_snap", BK_SNAP_SIZE, paddr=BK_SNAP_PADDR)
        for mr in (bk_in, bk_out, bk_heap, bk_snap):
            sdf.add_mr(mr)
        broker.add_map(Map(bk_in, 0x3000_0000, "rw", setvar_vaddr="bk_in_base"))
        broker.add_map(Map(bk_out, 0x3040_0000, "rw", setvar_vaddr="bk_out_base"))
        broker.add_map(Map(bk_heap, 0x5000_0000, "rw", setvar_vaddr="bk_heap_base", setvar_size="bk_heap_size"))
        broker.add_map(Map(bk_snap, 0x3340_0000, "rw", setvar_vaddr="bk_snap_base"))
        for pd in (serial_driver, serial_virt_tx, net_virt_tx, net_virt_rx, copier, broker):
            sdf.add_pd(pd)
        serial_system.add_client(broker)
        timer_system.add_client(broker)
        net_system.add_client_with_copier(broker, copier, **({"mac_addr": a.usb_mac} if a.usb_mac else {}))
        lwip = Sddf.Lwip(sdf, net_system, broker)
        if a.live:
            # the screen, whole, to the broker (the manager maps nothing of it): the window's frames go to the boot
            # loader's framebuffer at boot (0001-capdl-fb-window.patch); hw_fbinfo is added after render, as for the manager
            hw_fb_pd = broker
            fb = MemoryRegion(sdf, "hw_fb", LIVE_FB_WINDOW_SIZE, paddr=HW_FB_WINDOW_PADDR)
            sdf.add_mr(fb)
            broker.add_map(Map(fb, BK_FB_VADDR, "rw", cached=False, setvar_vaddr="bk_fb_base"))
            if a.live == 1:
                regs = MemoryRegion(sdf, "bk_fb_vbe_sink", 0x1000)
                sdf.add_mr(regs)
                broker.add_map(Map(regs, BK_FB_REGS_VADDR, "rw", setvar_vaddr="bk_fb_regs"))

    if a.keys:
        # the PD keys (docs/KBD_CHAT.md): the i8042 (0x60, 0x64, IRQ1 — the manager has no 0x64 without --hw-reset,
        # and the port check below says so if it ever does) and, with the USB network, the usb PD's USB keyboards
        assert not a.kbd, "--keys with --kbd: the installer's keyboard PD and the keys PD both want the keyboards"
        assert not a.hw_reset, "--keys with --hw-reset: the manager would own 0x64, the i8042's command port"
        spec = importlib.util.spec_from_file_location(
            "keys_meta", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "usb", "keys_meta.py"))
        keys_meta = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(keys_meta)
        assert not a.keys_broker or broker is not None, "--keys-broker needs --spark-broker"
        _, keys_cfg, kbd_usb_cfg = keys_meta.add_keys(
            sdf, i8042=True, usb=usb if a.usb_xhci else None, usb_ring_vaddr=USB_VADDR_KBD_RING,
            broker=broker if a.keys_broker else None)
        with open(f"{a.output}/keys_config.data", "wb") as f:
            f.write(keys_cfg)
        if kbd_usb_cfg is not None:
            with open(f"{a.output}/kbd_config_usb.data", "wb") as f:
                f.write(kbd_usb_cfg)
        print("[m1-meta] keys PD: i8042 (0x60, 0x64, IRQ1)" + (", USB keyboards from the usb PD" if a.usb_xhci else "")
              + (", text to the broker (bk_kbd_base)" if a.keys_broker else ", console only (no broker map)"))

    assert timer_system.connect()
    assert timer_system.serialise_config(a.output)
    if broker is not None:
        for name, system in (("serial", serial_system), ("net", net_system), ("lwip", lwip)):
            assert system.connect(), name
            assert system.serialise_config(a.output), name
    if netmux_ports:
        # nic/nic_config.h: the multiplexer's .netmux_config, each port's .net_driver_config (net_driver_config_t, the
        # same layout as sdfgen's — the port's end of its four queues and its channel) and .netport_config / .nic_config.
        # sdfgen's net_driver.data (the virtualisers' end) is the multiplexer's .net_driver_config.
        with open(f"{a.output}/net_driver.data", "rb") as f:
            drv = f.read()
        assert len(drv) == 88 and drv[:5] == b"sDDF\x05", "net_driver_config_t: 5 + 3 + 2 x 40 bytes"
        for off in (8, 48):
            assert struct.unpack_from("<H", drv, off + 32)[0] <= NETMUX_PORT_BUFS, "a port queue holds what the virtualisers have"

        def conns(base, ch):
            q = NETMUX_QUEUE_SIZE
            rx = struct.pack("<QQQQHB5x", base + PORT_OFFSETS[0], q, base + PORT_OFFSETS[1], q, NETMUX_PORT_BUFS, ch)
            tx = struct.pack("<QQQQHB5x", base + PORT_OFFSETS[2], q, base + PORT_OFFSETS[3], q, NETMUX_PORT_BUFS, ch)
            return rx + tx
        mac = bytes(int(x, 16) for x in a.usb_mac.split(":"))
        assert len(mac) == 6 and not mac[0] & 1
        mcfg = b"netmux/1" + struct.pack("<B6sx", len(netmux_ports), mac) + struct.pack("<QQ", NETMUX_VADDR_LINK, 0x1000)
        for i, (pname, pd, mux_ch, port_ch) in enumerate(netmux_ports):
            base = NETMUX_VADDR_PORTS + i * 0x10_0000
            mcfg += conns(base, mux_ch) + struct.pack("<QQ", base + PORT_OFFSETS[4], 0x1000)
            with open(f"{a.output}/{pname}_port_net.data", "wb") as f:
                f.write(drv[:8] + conns(PORT_VADDR, port_ch))
            pcfg = b"netport1" + struct.pack("<QQ", PORT_VADDR + PORT_OFFSETS[4], 0x1000)
            assert len(pcfg) == 24
            if pname == "usb":
                with open(f"{a.output}/usb_netport.data", "wb") as f:
                    f.write(pcfg)
            else:
                bits = sum(NIC_DRIVERS[d] for d in nic_drivers)
                ncfg = struct.pack("<8s6QBBBBI", b"uno-nic1", NIC_VADDR_REGS, NIC_WINDOW_SIZE, NIC_WINDOW_PLACEHOLDER,
                                   NIC_VADDR_DMA, NIC_DMA_PADDR, NIC_DMA_SIZE, NIC_CFG_IOPORT_ID, NIC_IRQ_ID,
                                   0x30 + NIC_IRQ_VECTOR, bits, 0) + pcfg
                assert len(ncfg) == 88, "nic_config_t"
                with open(f"{a.output}/nic_config.data", "wb") as f:
                    f.write(ncfg)
                with open(f"{a.output}/timer_client_nic.data", "rb") as f:
                    assert f.read()[:4] == b"sDDF"
        mcfg += bytes(96 * (4 - len(netmux_ports)))
        assert len(mcfg) == 32 + 4 * 96, "netmux_config_t"
        with open(f"{a.output}/netmux_config.data", "wb") as f:
            f.write(mcfg)
        print(f"[m1-meta] netmux: ports " + ", ".join(f"{i} {p[0]} (channel {p[2]}/{p[3]})" for i, p in enumerate(netmux_ports))
              + f"; nic: {'+'.join(nic_drivers)}, the Ethernet window {NIC_WINDOW_SIZE >> 10} KiB at {NIC_WINDOW_PLACEHOLDER:#x}, "
              f"rings {NIC_DMA_PADDR:#x}, 0xCF8, MSI {0x30 + NIC_IRQ_VECTOR:#x}; filters: the broker's MAC {a.usb_mac}")
    assert not a.files or a.usb_xhci, "--files: the UNO-FILES partition is the usb PD's (--usb-xhci)"
    files_ch_id, files_region_vaddr, files_region_size = 0xFF, 0, 0
    if a.files_broker:
        # docs/V4_USB_FILES.md step 5: the UFL1 ring (header + data) in both PDs, the broker's address patched in
        # (bk_files_base, as Spark's cell-system/sddf/meta.py does on their stand), one channel; the usb PD learns its end
        # and the region from .usb_files_config
        assert a.files and broker is not None, "--files-broker needs --files and --spark-broker"
        files_ring = MemoryRegion(sdf, "files_ring", FILES_RING_SIZE)
        sdf.add_mr(files_ring)
        usb.add_map(Map(files_ring, USB_VADDR_FILES, "rw"))
        broker.add_map(Map(files_ring, BK_FILES_VADDR, "rw", setvar_vaddr="bk_files_base"))
        files_ch = Channel(usb, broker, b_id=BK_FILES_CH)
        sdf.add_channel(files_ch)
        files_ch_id, files_region_vaddr, files_region_size = files_ch.pd_a_id, USB_VADDR_FILES, FILES_RING_SIZE
    if a.usb_xhci:
        # usbnet_config_t (usbnet/sddf/usbnet_config.h, 264 bytes): magic, policy, num_tx = 0, tick, rx_data (none:
        # link-only), status, tx_data[8] (none). The driver's .net_driver_config stays empty: link-only mode.
        region = lambda vaddr, paddr, size: struct.pack("<QQQ", vaddr, paddr, size)  # usbnet_region_t
        tx_regions = []
        if broker is not None:
            # the broker's TX data region (sdfgen allocates it; the usb PD reads it: the map is added after render)
            rendered = ET.fromstring(sdf.render())
            tx_mr = next(mr for mr in rendered.iter("memory_region") if mr.get("name") == TX_DATA_MR_BROKER)
            tx_regions.append((USB_VADDR_TX_DATA, int(tx_mr.get("phys_addr"), 0), int(tx_mr.get("size"), 0)))
        ucfg = b"usbnet/1" + struct.pack("<BBxxIIxxxx", USB_POLICY[a.usb_policy], len(tx_regions),
                                         USB_TICK_NS & 0xFFFF_FFFF, USB_TICK_NS >> 32)
        ucfg += region(USB_VADDR_RX_DMA, USBNET_RX_DMA_PADDR, USBNET_RX_DMA_SIZE) if broker is not None else region(0, 0, 0)
        ucfg += region(USB_VADDR_STATUS, 0, 0x1000)
        ucfg += b"".join(region(*r) for r in tx_regions) + region(0, 0, 0) * (8 - len(tx_regions))
        assert len(ucfg) == 264
        with open(f"{a.output}/usbnet_config.data", "wb") as f:
            f.write(ucfg)
        with open(f"{a.output}/usb_driver.data", "wb") as f:
            f.write(usb_drv_config)
        with open(f"{a.output}/timer_client_usb.data", "rb") as f:
            assert f.read()[:4] == b"sDDF"
        if a.files:
            # usb_files_config_t (usb/files_config.h, 48 bytes): magic, the GUID in GPT on-disk order (uuid.bytes_le),
            # the broker channel (the usb PD's end; 0xFF: none) and the UFL1 ring's address and size in the usb PD
            import uuid
            fcfg = struct.pack("<8s16sB7xQQ", b"unofil01", uuid.UUID(a.files).bytes_le, files_ch_id, files_region_vaddr,
                               files_region_size)
            assert len(fcfg) == 48
            with open(f"{a.output}/usb_files_config.data", "wb") as f:
                f.write(fcfg)
            print(f"[m1-meta] USB files: the UNO-FILES partition {uuid.UUID(a.files)} (docs/V4_USB_FILES.md)"
                  + (f", UFL1 ring {FILES_RING_SIZE:#x} at {USB_VADDR_FILES:#x} (usb) / {BK_FILES_VADDR:#x} (broker, bk_files_base), "
                     f"channel usb {files_ch_id} <-> broker {BK_FILES_CH}" if a.files_broker else ", no broker ring (--files-broker)"))
        print("[m1-meta] USB network: xHCI " + ("the first of its class through the PCI window, polled, no 0xCF8"
                                                if usb_window else f"{bdf}, BAR0 {bar:#x}, I/O APIC pin {pin}")
              + f", policy {a.usb_policy}, "
              + (f"sDDF net + Spark broker (MAC {a.usb_mac or 'sdfgen'}, TX data {tx_regions[0][1]:#x}/{tx_regions[0][2]:#x})"
                 if broker is not None else "link-only (no net broker)"))

    # sdfgen has no notion of <cspace>: add it to the rendered description
    root = ET.fromstring(sdf.render())
    # Microkit issues an I/O port range to one PD (seL4 refuses a second cap over issued ports): no two PDs' ranges may
    # overlap — 0xCF8 next to NVMe is the NVMe driver's (docs/USBNET.md §6)
    ports = []
    for pd in root.iter("protection_domain"):
        for io in pd.findall("ioport"):
            base, size = int(io.get("addr"), 0), int(io.get("size"), 0)
            for other, ob, os_ in ports:
                assert other == pd.get("name") or base + size <= ob or ob + os_ <= base, (
                    f"I/O ports {base:#x}+{size} of {pd.get('name')} overlap {ob:#x}+{os_} of {other}: one PD per port")
            ports.append((pd.get("name"), base, size))
    # memory at a fixed physical address only inside the RAM band (RAM_BAND above): the initialiser and the loader check
    # the band against the machine's memory map, nothing checks a region outside it
    for mr in root.iter("memory_region"):
        name, paddr = mr.get("name"), mr.get("phys_addr")
        if paddr is not None and name != "hw_fb":
            # the initialiser moves every frame in the framebuffer placeholder range: nothing else may lie there
            base = int(paddr, 0)
            assert base + int(mr.get("size"), 0) <= HW_FB_WINDOW_PADDR or HW_FB_WINDOW_PADDR + HW_FB_WINDOW_RANGE <= base, (
                f"memory region {name} at {base:#x} is in the framebuffer window's placeholder range "
                f"{HW_FB_WINDOW_PADDR:#x}+{HW_FB_WINDOW_RANGE:#x} (0001-capdl-fb-window.patch): the initialiser would move it")
        if paddr is not None and name != "nic_regs":
            # the Ethernet class's window placeholder range (0002-capdl-pci-window.patch "nic"): moved by the initialiser
            base = int(paddr, 0)
            assert base + int(mr.get("size"), 0) <= NIC_WINDOW_PLACEHOLDER or NIC_WINDOW_PLACEHOLDER + (4 << 20) <= base, (
                f"memory region {name} at {base:#x} is in the Ethernet window's placeholder range")
        if paddr is None or name in DEVICE_MRS or name.endswith("_regs"):
            continue
        base, size = int(paddr, 0), int(mr.get("size"), 0)
        assert RAM_BAND[0] <= base and base + size <= RAM_BAND[1], (
            f"memory region {name} at {base:#x}+{size:#x} is outside the RAM band {RAM_BAND[0]:#x}..{RAM_BAND[1]:#x} "
            "(manager/sys/ram_band.txt): firmware may keep it for itself and nothing would say so")
    if broker is not None:
        usb_pd = next(pd for pd in root.iter("protection_domain") if pd.get("name") == "usb")
        ET.SubElement(usb_pd, "map", mr=TX_DATA_MR_BROKER, vaddr=hex(USB_VADDR_TX_DATA), perms="r")
    # no two regions at fixed physical addresses overlap; no two maps in a PD overlap (a port's queues and pages are
    # placed by hand next to sdfgen's own); no two interrupts share a vector
    sizes = {mr.get("name"): int(mr.get("size"), 0) for mr in root.iter("memory_region")}
    fixed = sorted((int(mr.get("phys_addr"), 0), sizes[mr.get("name")], mr.get("name"))
                   for mr in root.iter("memory_region") if mr.get("phys_addr") is not None)
    for (b1, s1, n1), (b2, _, n2) in zip(fixed, fixed[1:]):
        assert b1 + s1 <= b2, f"memory regions {n1} ({b1:#x}+{s1:#x}) and {n2} ({b2:#x}) overlap"
    vectors = {}
    for pd in root.iter("protection_domain"):
        maps = sorted((int(m.get("vaddr"), 0), sizes[m.get("mr")], m.get("mr")) for m in pd.findall("map"))
        for (v1, s1, n1), (v2, _, n2) in zip(maps, maps[1:]):
            assert v1 + s1 <= v2, f"PD {pd.get('name')}: maps of {n1} ({v1:#x}+{s1:#x}) and {n2} ({v2:#x}) overlap"
        for irq in pd.findall("irq"):
            v = irq.get("vector")
            assert v not in vectors, f"IRQ vector {v} of {pd.get('name')} is {vectors.get(v)}'s too"
            vectors[v] = pd.get("name")
    if hw_fb_pd is not None:
        # sdfgen has no page_size and no prefill_bootinfo either: the window's 2 MiB pages, and the page with the
        # bootinfo's framebuffer chunk (header: id 4, len; then addr u64, pitch, width, height u32, bpp, type u8),
        # read-only in the PD that draws the screen. With a fixed --hw-fb the page is there too (all zero when the
        # boot loader passed no framebuffer): the PD uses it only when built for the dynamic window.
        if hw_fb_dynamic:
            mr = next(e for e in root.iter("memory_region") if e.get("name") == "hw_fb")
            mr.set("page_size", hex(HW_FB_WINDOW_PAGE))
        last_mr = [e for e in root if e.tag == "memory_region"][-1]
        info = ET.Element("memory_region", name="hw_fbinfo", prefill_bootinfo="x86_framebuffer")
        root.insert(list(root).index(last_mr) + 1, info)
        pd = next(e for e in root.iter("protection_domain") if e.get("name") == hw_fb_pd.name)
        if hw_fb_pd is broker:
            # Spark's BK_SCREEN=2 reads it through the setvar; BK_SCREEN=1 has no such symbol (the page is mapped, unread)
            ET.SubElement(pd, "map", mr="hw_fbinfo", vaddr=hex(BK_FBINFO_VADDR), perms="r", cached="true",
                          **({"setvar_vaddr": "bk_fbinfo"} if a.live == 2 else {}))
        else:
            ET.SubElement(pd, "map", mr="hw_fbinfo", vaddr=hex(HW_FBINFO_VADDR), perms="r", cached="true")
    pd = next(e for e in root.iter("protection_domain") if e.get("name") == "vm_manager")
    cspace = ET.SubElement(pd, "cspace")
    ET.SubElement(cspace, "cap_cnode", slot=str(SLOT_CNODE), size_bits=str(a.cnode_bits))
    ET.SubElement(cspace, "cap_asid_pool", slot=str(SLOT_ASID_POOL))
    ET.SubElement(cspace, "cap_sched_control", slot=str(SLOT_SCHED_CONTROL))
    ET.SubElement(cspace, "cap_tcb", slot=str(SLOT_TCB), pd="vm_manager")
    for i, bits in enumerate(untyped):
        ET.SubElement(cspace, "cap_untyped", slot=str(SLOT_UNTYPED + i), size_bits=str(bits))
    if pt_bdf:
        ET.SubElement(cspace, "cap_irq_control", slot=str(SLOT_IRQ_CONTROL))
        ET.SubElement(cspace, "cap_io_space", slot=str(SLOT_IO_SPACE))
        ET.SubElement(cspace, "cap_root_cnode", slot=str(SLOT_ROOT_CNODE))
        for i, (_, paddr, bits, _, _) in enumerate(PT_BARS):
            ET.SubElement(cspace, "cap_untyped", slot=str(SLOT_BAR_UNTYPED + i), size_bits=str(bits), paddr=hex(paddr))
    ET.indent(root)
    with open(f"{a.output}/{a.sdf}", "w") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n")

    # the channel sdfgen gave the manager towards the timer driver: timer_client_config_t.driver_id
    with open(f"{a.output}/timer_client_vm_manager.data", "rb") as f:
        timer_cfg = f.read()
    assert timer_cfg[:4] == b"sDDF" and len(timer_cfg) >= 6
    timer_ch = timer_cfg[5]

    wide = [int(x) for x in a.churn_wide.split("x")]
    assert len(wide) == 2
    ut = [(SLOT_UNTYPED + i, bits) for i, bits in enumerate(untyped)] + [(0, 0)] * (MAX_UNTYPED - len(untyped))
    ctl_rate = [int(x) for x in a.ctl_rate.split(",")]
    assert len(ctl_rate) == 3
    devs = []
    if pt_bdf:
        bars = []
        for i, (index, paddr, bits, addr, msix) in enumerate(PT_BARS):
            bars += [index, paddr, bits, SLOT_BAR_UNTYPED + i, addr, msix]
        devs.append([pt_bdf, a.pt_domain, len(PT_BARS)] + bars)
    dev_words = [w for d in devs for w in d] + [0] * (DEV_WORDS * (MAX_DEV - len(devs)))
    cfg = struct.pack(
        "<8s6Q" + "2Q" * MAX_UNTYPED + "12Q" + "6Q" + "%dQ" % (DEV_WORDS * MAX_DEV) + "Q" + "8Q",
        b"UNOMGR01", SLOT_CNODE, a.cnode_bits, SLOT_ASID_POOL, SLOT_SCHED_CONTROL, SLOT_TCB, len(untyped),
        *[x for pair in ut for x in pair],
        timer_ch, ctl_ch, a.tests, a.churn, *wide, CTL_REQ_VADDR, CTL_RSP_VADDR,
        *ctl_rate, clk_vaddr,
        *( [SLOT_IRQ_CONTROL, SLOT_IO_SPACE, SLOT_ROOT_CNODE, CFG_IOPORT_ID] if pt_bdf else [0, 0, 0, TCO_CFG_IOPORT_ID if a.tco else NO_CHANNEL] ),
        a.pt_test, len(devs), *dev_words, RTC_IOPORT_ID, *tco,
    )
    # NVMe (cfg.rs blk_*): the channel, the three queue pages and the data window; none without --tests 512
    blk = [blk_ch, BLK_INFO_VADDR, BLK_REQ_VADDR, BLK_RESP_VADDR, BLK_QUEUE_CAP, BLK_DATA_VADDR, NVME_DATA_PADDR, BLK_DATA_SIZE] \
        if a.tests & TEST_NVME else [NO_CHANNEL, 0, 0, 0, 0, 0, 0, 0]
    cfg += struct.pack("<8Q", *blk)
    # A/B (cfg.rs ab_*, reset_ioport): none without --tests 2048
    cfg += struct.pack("<5Q", *ab)
    # the installer's keyboard (cfg.rs kbd_*): none without --kbd
    cfg += struct.pack("<2Q", kbd_ch, KBD_RING_VADDR if a.kbd else 0)
    assert len(cfg) == 760, "MgrConfig (manager/sel4/mgr/src/cfg.rs) is 760 bytes"
    with open(f"{a.output}/mgr_config.data", "wb") as f:
        f.write(cfg)
    if a.tests & TEST_NVME:
        # the driver's .blk_driver_config (sddf/blk/config.h blk_driver_config_t, 64 bytes: magic, then the
        # virtualiser's connection — storage_info, req_queue, resp_queue as vaddr+size, num_buffers, id) and its
        # .device_resources (sddf/resources/device.h, 1608 bytes: magic, counts, 64 regions of vaddr, size, io_addr,
        # 64 IRQ ids), in nvme.h's NVME_RES_* order with BAR0 first; the driver checks both sizes
        drv = struct.pack("<5s3x6QHB5x", b"sDDF\x02", NVME_Q_VADDR, BLK_INFO_SIZE, NVME_Q_VADDR + 0x1_0000, BLK_REQ_SIZE,
                          NVME_Q_VADDR + 0x2_0000, BLK_RESP_SIZE, BLK_QUEUE_CAP, blk_driver_ch)
        assert len(drv) == 64
        regions = [(NVME_BAR0_VADDR, NVME_BAR0_SIZE, a.nvme_bar0)] + [(v, s, p) for _, v, s, p in NVME_REGIONS]
        words = [w for r in regions for w in r] + [0] * (3 * (64 - len(regions)))
        res = struct.pack("<5sBBx" + "192Q" + "64B", b"sDDF\x01", len(regions), 1, *words, NVME_IRQ_ID, *([0] * 63))
        assert len(res) == 1608
        with open(f"{a.output}/blk_driver.data", "wb") as f:
            f.write(drv)
        with open(f"{a.output}/blk_driver_device_resources.data", "wb") as f:
            f.write(res)
        with open(f"{a.output}/timer_client_blk_driver.data", "rb") as f:
            assert f.read()[:4] == b"sDDF"
        where = (f"the first NVMe class device, BAR0 through the window at {a.nvme_bar0:#x}" if nvme_window
                 else f"00:{a.nvme_dev:02x}.0, BAR0 {a.nvme_bar0:#x}")
        irq = f"MSI vector {0x30 + NVME_IRQ_VECTOR:#x}" if a.nvme_irq == "msi" else f"I/O APIC pin {a.nvme_pin}"
        print(f"[m1-meta] NVMe: {where}, {irq}; manager channel {blk_ch}, "
              f"driver channel {blk_driver_ch}, queues of {BLK_QUEUE_CAP}, data window {BLK_DATA_SIZE >> 20} MiB at {NVME_DATA_PADDR:#x}")
    if a.kbd:
        # kbd_pd.c kbd_config_t (24 bytes): magic, the ring's address in the PD, the channel to the manager
        with open(f"{a.output}/kbd_config.data", "wb") as f:
            f.write(struct.pack("<8sQB7x", b"unokbd01", KBD_VADDR_RING, kbd_mgr_ch))
        with open(f"{a.output}/usb_driver_kbd.data", "wb") as f:
            f.write(kbd_drv_config)
        with open(f"{a.output}/timer_client_kbd.data", "rb") as f:
            assert f.read()[:4] == b"sDDF"
        print(f"[m1-meta] keyboard: xHCI through the PCI window, polled, no 0xCF8; DMA {KBD_DMA_PADDR:#x}; "
              f"manager channel {kbd_ch}, kbd channel {kbd_mgr_ch}, ring at {KBD_RING_VADDR:#x}")
    if a.tests & CONTROLLER_TESTS:
        with open(f"{a.output}/timer_client_controller.data", "rb") as f:
            ctl_timer = f.read()
        assert ctl_timer[:4] == b"sDDF"
        script = [int(x) for x in a.ctl.split(",")]
        assert len(script) == 4
        # the limit the manager will apply (as server.rs resolves zeros), for the flood test's arithmetic
        rate, burst = ctl_rate[:2] if ctl_rate[0] and ctl_rate[1] else MODEL_CTL_RATE[:2]
        strikes = ctl_rate[2] or MODEL_CTL_RATE[2]
        m2 = [int(x) for x in a.m2.split(",")]
        assert len(m2) == 2
        b3 = [int(x) for x in a.b3.split(",")]
        assert len(b3) == 4
        # suites: bit 0 the M1 uno-ctl script, bit 1 the M2 resize script, bit 2 the B3 memory script,
        # bit 3 the uno-ctl 1.3 script (V13, with the M1 script), bit 4 the C5.1 snapshot script, bit 5 the PAUSE script
        suites = (1 if a.tests & 4 else 0) | (2 if a.tests & 8 else 0) | (4 if a.tests & 16 else 0) | (8 if a.tests & 4 else 0) \
            | (16 if a.tests & 32 else 0) | (32 if a.tests & 128 else 0)
        with open(f"{a.output}/ctl_config.data", "wb") as f:
            f.write(struct.pack("<8s22Q", b"UNOCTL01", controller_ch, ctl_timer[5], CTL_REQ_VADDR, CTL_RSP_VADDR,
                                *script, clk_vaddr, rate, burst, strikes, suites, *m2,
                                (0x8000_0000 | pt_bdf) if pt_bdf else 0, *b3, a.c5, a.pause))
    print(f"[m1-meta] manager: timer channel {timer_ch}, ctl channel {ctl_ch}, untyped 2^{untyped}, "
          f"CNode 2^{a.cnode_bits}, tests {a.tests:#x}, churn {a.churn} + {a.churn_wide}; config {len(cfg)} bytes")


if __name__ == "__main__":
    main()
