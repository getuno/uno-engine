#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Include in a system's Makefile (with SDDF, CFLAGS, LD, LDFLAGS, LIBS set as sDDF's snippets expect) to build
# usbnet_driver.elf: the USB Ethernet net driver PD. USBH_OBJS names the object(s) that implement usbh.h —
# A's xHCI driver (in-PD layout) or the queue client shim (two-PD layout); default: the null host (no
# controller, boots the system before the xHCI is in).
#
USBNET_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
USBNET_OBJS := usbnet/usbnet.o usbnet/usbnet_match.o usbnet/asix.o usbnet/rndis.o usbnet/usb_desc.o usbnet/cdc_ecm.o usbnet/usbnet_driver.o
USBH_OBJS ?= usbnet/usbh_null.o
# USBNET_HID_KBD=1 (docs/KBD_CHAT.md): USB keyboards in this PD too — usb/hid_kbd.c (the caller adds
# $(USBH_HID_KBD_OBJS) of usb/usbh_xhci.mk to USBH_OBJS) and the ring to the PD keys, enabled by .kbd_config
USBNET_KBD_CFLAGS := $(if $(filter 1,$(USBNET_HID_KBD)),-DUSBNET_HID_KBD)
# USBNET_FILES=1 (docs/V4_USB_FILES.md): the stick's files — usb/msc.c + usb/files.c (the caller adds $(USBH_MSC_OBJS) of
# usb/usbh_xhci.mk to USBH_OBJS), driven from this PD's timer tick; enabled by .usb_files_config
USBNET_KBD_CFLAGS += $(if $(filter 1,$(USBNET_FILES)),-DUSBNET_FILES)
# usb/files_config.h (the .usb_files_config section, docs/V4_USB_FILES.md); nic/netport.h, nic/nic_config.h: the port
# to the multiplexer (.netport_config, docs/V_LIVE.md §5)
USBNET_KBD_CFLAGS += -I$(USBNET_DIR)/../usb -I$(USBNET_DIR)/../nic

usbnet_driver.elf: $(USBNET_OBJS) $(USBH_OBJS)
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

usbnet/%.o: $(USBNET_DIR)/%.c $(CHECK_FLAGS_BOARD_MD5) | $(SDDF_LIBC_INCLUDE)
	mkdir -p usbnet
	$(CC) $(CFLAGS) $(USBNET_KBD_CFLAGS) -I$(USBNET_DIR) -c -o $@ $<

usbnet/%.o: $(USBNET_DIR)/sddf/%.c $(CHECK_FLAGS_BOARD_MD5) | $(SDDF_LIBC_INCLUDE)
	mkdir -p usbnet
	$(CC) $(CFLAGS) $(USBNET_KBD_CFLAGS) -I$(USBNET_DIR) -c -o $@ $<

clean::
	rm -rf usbnet
clobber::
	rm -f usbnet_driver.elf
