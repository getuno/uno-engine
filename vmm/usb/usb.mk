#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm USB stand: PD `usb` = xHCI host library (usb/xhci.c, usbh.h) + test class drivers (usb/usb_test.c),
# plus the sDDF HPET timer driver;
# board x86_64_generic_vtx. Invoked by the top-level Makefile (make usb-qemu), not directly. Runs in BUILD_DIR.
#
PYTHON ?= python3
MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
UTIL := $(SDDF)/util
METAPROGRAM := $(USB_SRC)/meta.py
USB_META_ARGS ?=

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_vtx x86_64_generic_svm

SYSTEM_FILE := usb.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(USB_SRC)

CFLAGS += \
	  -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  $(USB_CFLAGS) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(USB_SRC)

LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

include $(SDDF)/util/util.mk
include ${SDDF}/drivers/timer/${TIMER_DRIV_DIR}/timer_driver.mk

IMAGES := timer_driver.elf usb.elf

CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

$(IMAGES): libsddf_util_debug.a

xhci.o: $(USB_SRC)/xhci.c $(USB_SRC)/xhci.h $(USB_SRC)/usbh.h $(USB_SRC)/usb_sys.h $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<

usb_test.o: $(USB_SRC)/usb_test.c $(USB_SRC)/usbh.h $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<

hid_kbd.o: $(USB_SRC)/hid_kbd.c $(USB_SRC)/hid_kbd.h $(USB_SRC)/usbh.h $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<

# USB_EXTRA_OBJS: more of usb/*.c in the PD (the files stand: msc.o lba_guard.o fat32w.o files.o)
USB_EXTRA_OBJS ?=
%.o: $(USB_SRC)/%.c $(USB_SRC)/usbh.h $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<

usb.elf: usb_test.o xhci.o hid_kbd.o $(USB_EXTRA_OBJS) libsddf_util_debug.a
	$(LD) $(LDFLAGS) usb_test.o xhci.o hid_kbd.o $(USB_EXTRA_OBJS) $(LIBS) -o $@

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) $(USB_META_ARGS)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_usb.data usb.elf
	$(OBJCOPY) --update-section .usb_driver_config=usb_driver.data usb.elf

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

CFLAGS += -MD -MP
-include $(wildcard *.d)
