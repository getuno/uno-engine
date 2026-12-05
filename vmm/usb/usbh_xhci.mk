#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# usbh_xhci.mk — link A's xHCI host (usb/xhci.c, the usbh.h implementation) into another PD's build, e.g. the
# usbnet PD (usbnet/stand/stand.mk): `include $(ROOT)/usb/usbh_xhci.mk` and `USBH_OBJS = $(USBH_XHCI_OBJS)`.
# Expects sDDF's build conventions (CC, CFLAGS with the board/sDDF includes, CHECK_FLAGS_BOARD_MD5,
# SDDF_LIBC_INCLUDE). The PD must define the .timer_client_config section (it is an sDDF timer client), and its
# ELF needs the controller's .usb_driver_config section, written by usb/meta.py:add_usb_host():
#     $(OBJCOPY) --update-section .usb_driver_config=usb_driver.data <pd>.elf
#
USBH_XHCI_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
USBH_XHCI_OBJS := usbh_xhci/xhci.o
USBH_HID_KBD_OBJS := usbh_xhci/hid_kbd.o   # the HID keyboard class driver (usb/hid_kbd.h), if the PD wants it
# the stick's files (docs/V4_USB_FILES.md): mass storage class driver, LBA guard, FAT32 writer and their glue (usb/files.h)
USBH_MSC_OBJS := usbh_xhci/msc.o usbh_xhci/lba_guard.o usbh_xhci/fat32w.o usbh_xhci/files.o

usbh_xhci/%.o: $(USBH_XHCI_DIR)/%.c $(USBH_XHCI_DIR)/xhci.h $(USBH_XHCI_DIR)/usbh.h $(USBH_XHCI_DIR)/usb_sys.h $(USBH_XHCI_DIR)/hid_kbd.h \
		$(USBH_XHCI_DIR)/msc.h $(USBH_XHCI_DIR)/files.h $(USBH_XHCI_DIR)/blkdev.h $(USBH_XHCI_DIR)/lba_guard.h $(USBH_XHCI_DIR)/fat32w.h \
		$(CHECK_FLAGS_BOARD_MD5) | $(SDDF_LIBC_INCLUDE)
	mkdir -p usbh_xhci
	$(CC) $(CFLAGS) -I$(USBH_XHCI_DIR) -c -o $@ $<

clean::
	rm -rf usbh_xhci
