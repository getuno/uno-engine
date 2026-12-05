#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm wdog stand: sDDF HPET timer driver + wdog (wdog/wdog.c) + manager stub + hog (wdog/stand/).
# Invoked by the top-level Makefile (make wdog-qemu), not directly. Runs in BUILD_DIR.
#
PYTHON ?= python3
MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
METAPROGRAM := $(WDOG_SRC)/meta.py
WDOG_META_ARGS ?=

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_vtx x86_64_generic_svm

SYSTEM_FILE := wdog.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(WDOG_SRC)

CFLAGS += \
	  -Wall -Wextra -Werror -Wno-unused-parameter \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(WDOG_SRC)

LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

include $(SDDF)/util/util.mk
include ${SDDF}/drivers/timer/${TIMER_DRIV_DIR}/timer_driver.mk

IMAGES := timer_driver.elf wdog.elf wdog_stub.elf wdog_hog.elf

CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) $(WDOG_NO_SDDF) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

$(IMAGES): libsddf_util_debug.a

# WDOG_NO_SDDF=1: the PD as a system without sDDF builds it (wdog_print.h; Spark's cell-system): no sDDF in wdog.elf
WDOG_NO_SDDF ?=
WDOG_PD_CFLAGS := $(if $(WDOG_NO_SDDF),-DWDOG_NO_SDDF)
WDOG_PD_LIBS := $(if $(WDOG_NO_SDDF),--start-group -lmicrokit -Tmicrokit.ld --end-group,$(LIBS))

wdog_pd.o: $(WDOG_SRC)/wdog.c $(WDOG_SRC)/wdog_print.h $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) $(WDOG_PD_CFLAGS) -c -o $@ $<
tco.o: $(WDOG_SRC)/tco.c $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<
stub.o: $(WDOG_SRC)/stand/stub.c $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<
hog.o: $(WDOG_SRC)/stand/hog.c $(CHECK_FLAGS_BOARD_MD5)
	$(CC) $(CFLAGS) -c -o $@ $<

wdog.elf: wdog_pd.o tco.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) wdog_pd.o tco.o $(WDOG_PD_LIBS) -o $@
wdog_stub.elf: stub.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) stub.o $(LIBS) -o $@
wdog_hog.elf: hog.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) hog.o $(LIBS) -o $@

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) $(WDOG_META_ARGS)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_mgr_stub.data wdog_stub.elf
	$(OBJCOPY) --update-section .wdog_stub_config=wdog_stub_config.data wdog_stub.elf
	$(OBJCOPY) --update-section .wdog_config=wdog_config.data wdog.elf

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

CFLAGS += -MD -MP
-include $(wildcard *.d)
