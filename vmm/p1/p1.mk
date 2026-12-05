#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm P1: Linux guest on AMD SVM with a passed-through PCI device. Derived from libvmm d2e3716 examples/virtio_pci/
# virtio_pci.mk (x86 branch): same system, VMM sources from v5/, our SDK (board
# x86_64_generic_svm) and our libvmm/sDDF trees (build/v5/libvmm with v5/patches applied).
# Invoked by the top-level Makefile (make v5-amd), not directly. Runs in BUILD_DIR.
#
PYTHON ?= python3
IASL ?= iasl

LIBVMM_TOOLS := $(LIBVMM)/tools
MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
SDDF_INCLUDE := $(SDDF)/include/sddf
UTIL := $(SDDF)/util

SERIAL_COMPONENTS := $(SDDF)/serial/components

CLIENT_VM := $(LIBVMM)/examples/virtio_pci/client_vm/x86_64
METAPROGRAM := $(P1_SRC)/meta.py

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm

SYSTEM_FILE := v5.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

CLIENT_VM_USERLEVEL_INIT ?= blk_client_init
CLIENT_VM_USERLEVEL_HOME :=

vpath %.c $(SDDF) $(LIBVMM) $(P1_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	  -DP1_TEST_HOOKS \
	  $(P1_CFLAGS) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(LIBVMM)/include

LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

include $(SDDF)/util/util.mk
include ${SDDF}/drivers/timer/${TIMER_DRIV_DIR}/timer_driver.mk
include ${SDDF}/drivers/serial/${UART_DRIV_DIR}/serial_driver.mk
include $(SERIAL_COMPONENTS)/serial_components.mk
include $(LIBVMM)/vmm.mk
include $(LIBVMM_TOOLS)/linux/blk/blk_init.mk

IMAGES := client_vmm.elf timer_driver.elf serial_driver.elf serial_virt_tx.elf \
	serial_virt_rx.elf

# not .board_cflags-: sDDF common.mk names its own stamp so and its rule removes .board_cflags-*
CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

$(IMAGES): libsddf_util_debug.a

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) $(P1_META_ARGS)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .device_resources=serial_driver_device_resources.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_driver_config=serial_driver_config.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_virt_rx_config=serial_virt_rx.data serial_virt_rx.elf
	$(OBJCOPY) --update-section .serial_virt_tx_config=serial_virt_tx.data serial_virt_tx.elf
	$(OBJCOPY) --update-section .serial_client_config=serial_client_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .vmm_config=vmm_CLIENT_VMM.data client_vmm.elf

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

.PHONY: client_vm
client_vm:
	mkdir -p client_vm

client_vm/rootfs.cpio.gz: ${INITRD} $(CLIENT_VM_USERLEVEL_INIT) |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ \
		--startup $(CLIENT_VM_USERLEVEL_INIT)

client_vm/vm_dsdt.aml: $(CLIENT_VM)/virtio_pci_dsdt.dsl |client_vm
	$(IASL) -p $@ $^ >/dev/null

client_vm/vmm.o: $(P1_SRC)/client_vmm.c $(P1_SRC)/passthrough.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/images.o: $(LIBVMM)/tools/package_guest_images.S ${LINUX} $(CHECK_FLAGS_BOARD_MD5) \
	                client_vm/vm_dsdt.aml client_vm/rootfs.cpio.gz
	$(CC) -c -g3 -x assembler-with-cpp \
		-DGUEST_KERNEL_IMAGE_PATH=\"${LINUX}\" \
		-DGUEST_DSDT_AML_PATH=\"client_vm/vm_dsdt.aml\" \
		-DGUEST_INITRD_IMAGE_PATH=\"client_vm/rootfs.cpio.gz\" \
		-target $(TARGET) \
		$(LIBVMM)/tools/package_guest_images.S -o $@

client_vm/passthrough.o: $(P1_SRC)/passthrough.c $(P1_SRC)/passthrough.h $(P1_SRC)/msix.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/msix.o: $(P1_SRC)/msix.c $(P1_SRC)/msix.h $(P1_SRC)/passthrough.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vmm.elf: client_vm/vmm.o client_vm/passthrough.o client_vm/msix.o client_vm/images.o libvmm.a |client_vm
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# header dependencies of the client_vm/*.o objects built here (as manager/sys/m1.mk, 788bff5): the toolchain's
# -MD writes client_vm/<obj>.d; without reading it a libvmm or sDDF patch that changes a structure leaves these
# objects with the old layout next to a libvmm.a with the new one. -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o client_vm/vmm.o client_vm/passthrough.o client_vm/msix.o
