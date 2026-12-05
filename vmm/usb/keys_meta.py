#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# keys_meta.py — the PD «keys» (usb/keys_pd.c, docs/KBD_CHAT.md) in a system description, for any system's meta.py
# (manager/sys/meta.py --keys; E1's v-live): add_keys() adds the PD, the i8042 (I/O ports 0x60 and 0x64 and IRQ1,
# all three to this PD only), the USB keyboards' ring from the usb PD (usb/kbd_ring.h), the UKT1 text page
# (usb/kbd_text.h) and, when there is a broker, its map and channel. It returns the bytes of the keys PD's
# .keys_config and of the usb PD's .kbd_config (None without a usb PD); the caller writes them to files and
# objcopies them into keys.elf and usbnet_driver.elf (built with USBNET_HID_KBD=1).
#
import struct

from sdfgen import SystemDescription

ProtectionDomain = SystemDescription.ProtectionDomain
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel
IrqIoapic = SystemDescription.IrqIoapic
IoPort = SystemDescription.IoPort

KEYS_PRIORITY = 100            # below the usb PD (101), above the net copier (98) and the broker (97)
# the keys PD's ids (usb/keys_pd.c reads them from .keys_config); sdfgen allocates I/O port, IRQ and channel ids of a
# PD from one pool, so they differ
KEYS_DATA_PORT_ID = 0          # I/O port 0x60
KEYS_CMD_PORT_ID = 1           # I/O port 0x64
KEYS_IRQ_CH = 2
KEYS_USB_CH = 3
KEYS_BROKER_CH = 4
KEYS_IOAPIC_VECTOR = 14        # the IRQ's vector argument (CPU vector 0x30 + it); 11 NVMe, 12 USB, 13 COM1
KEYS_VADDR_RING = 0x4000_0000  # usb/kbd_ring.h, in the keys PD
KEYS_VADDR_TEXT = 0x4000_1000  # usb/kbd_text.h, in the keys PD
KBD_RING_SIZE = 0x1000
KBD_TEXT_SIZE = 0x1000
BROKER_VADDR_TEXT = 0x3480_0000  # the UKT1 page in the broker (setvar_vaddr bk_kbd_base)
NONE = 0xFF


def add_keys(sdf, *, i8042=True, usb=None, usb_ring_vaddr=None, broker=None, broker_ch=None, elf="keys.elf"):
    """Adds the PD keys. usb: the usb PD (hid_kbd linked in) and usb_ring_vaddr the ring's address there; broker:
    the broker PD (its UKT1 map gets setvar_vaddr "bk_kbd_base"; broker_ch its channel id, None: sdfgen picks).
    Returns (keys PD, .keys_config bytes, the usb PD's .kbd_config bytes or None)."""
    keys = ProtectionDomain("keys", elf, priority=KEYS_PRIORITY, stack_size=0x4000)
    sdf.add_pd(keys)
    irq_ch = NONE
    if i8042:
        keys.add_ioport(IoPort(0x60, 1, KEYS_DATA_PORT_ID))
        keys.add_ioport(IoPort(0x64, 1, KEYS_CMD_PORT_ID))
        keys.add_irq(IrqIoapic(ioapic_id=0, pin=1, vector=KEYS_IOAPIC_VECTOR, id=KEYS_IRQ_CH,
                               trigger=IrqIoapic.Trigger.EDGE, polarity=IrqIoapic.Polarity.ACTIVEHIGH))
        irq_ch = KEYS_IRQ_CH
    text = MemoryRegion(sdf, "kbd_text", KBD_TEXT_SIZE)
    sdf.add_mr(text)
    keys.add_map(Map(text, KEYS_VADDR_TEXT, "rw"))
    ring_vaddr, usb_ch, kbd_cfg = 0, NONE, None
    if usb is not None:
        assert usb_ring_vaddr is not None, "add_keys(usb=...): the ring's address in the usb PD"
        ring = MemoryRegion(sdf, "kbd_ring", KBD_RING_SIZE)
        sdf.add_mr(ring)
        usb.add_map(Map(ring, usb_ring_vaddr, "rw"))
        keys.add_map(Map(ring, KEYS_VADDR_RING, "rw"))
        ch = Channel(usb, keys, b_id=KEYS_USB_CH)
        sdf.add_channel(ch)
        ring_vaddr, usb_ch = KEYS_VADDR_RING, KEYS_USB_CH
        # kbd_config_t (usb/kbd_pd.c, usbnet/sddf/usbnet_driver.c): magic, the ring here, the channel to keys
        kbd_cfg = struct.pack("<8sQB7x", b"unokbd01", usb_ring_vaddr, ch.pd_a_id)
    broker_id = NONE
    if broker is not None:
        broker.add_map(Map(text, BROKER_VADDR_TEXT, "rw", setvar_vaddr="bk_kbd_base"))
        ch = Channel(keys, broker, a_id=KEYS_BROKER_CH, **({"b_id": broker_ch} if broker_ch is not None else {}))
        sdf.add_channel(ch)
        broker_id = KEYS_BROKER_CH
    cfg = struct.pack("<8sQQBBBBB3x", b"unokeys1", ring_vaddr, KEYS_VADDR_TEXT, irq_ch, usb_ch, broker_id,
                      KEYS_DATA_PORT_ID, KEYS_CMD_PORT_ID)
    assert len(cfg) == 32 and (kbd_cfg is None or len(kbd_cfg) == 24)
    return keys, cfg, kbd_cfg
