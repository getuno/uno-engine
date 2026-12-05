#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm X2: Linux guest with several VCPUs on AMD SVM. Derived from v5/v5.mk: same system,
# VMM sources from x2/, libvmm = the V5a tree + x2/patches/libvmm, Microkit tool = the one in
# build/x2/sdk (x2/patches/microkit: x86 VMs with several VCPUs).
# Intel VT-x (make x2-vmx-smp): board x86_64_generic_vtx from build/x2/sdk-vmx, libvmm =
# build/x2/libvmm-vmx (+ x1/patches/libvmm + x2/patches/libvmm-vmx).
# Invoked by the top-level Makefile (make x2-smp / x2-hotplug), not directly. Runs in BUILD_DIR.
#
PYTHON ?= python3
IASL ?= iasl

LIBVMM_TOOLS := $(LIBVMM)/tools
MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
SDDF_INCLUDE := $(SDDF)/include/sddf
UTIL := $(SDDF)/util

SERIAL_COMPONENTS := $(SDDF)/serial/components
BLK_COMPONENTS := $(SDDF)/blk/components
NET_COMPONENTS := $(SDDF)/network/components

CLIENT_VM := $(LIBVMM)/examples/virtio_pci/client_vm/x86_64
METAPROGRAM := $(X2_SRC)/meta.py

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm x86_64_generic_vtx

SYSTEM_FILE := x2.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

CLIENT_VM_USERLEVEL_INIT ?= blk_client_init net_client_init
CLIENT_VM_USERLEVEL_HOME :=

vpath %.c $(SDDF) $(LIBVMM) $(X2_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	  -DGUEST_MAX_NUM_VCPUS=8UL \
	  -DX2_NUM_VCPUS=$(X2_VCPUS) -DX2_ONLINE_VCPUS=$(X2_ONLINE) -DX2_TICK_MIN_US=$(X2_TICK_MIN_US) \
	  $(X2_CFLAGS) \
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
include ${SDDF}/drivers/blk/${BLK_DRIV_DIR}/blk_driver.mk
include $(BLK_COMPONENTS)/blk_components.mk
include ${SDDF}/drivers/network/${NET_DRIV_DIR}/eth_driver.mk
include $(NET_COMPONENTS)/network_components.mk
include $(LIBVMM)/vmm.mk
include $(LIBVMM_TOOLS)/linux/blk/blk_init.mk
include $(LIBVMM_TOOLS)/linux/net/net_init.mk

IMAGES := client_vmm.elf timer_driver.elf blk_driver.elf blk_virt.elf serial_driver.elf serial_virt_tx.elf \
	serial_virt_rx.elf network_virt_rx.elf network_virt_tx.elf eth_driver.elf network_copy.elf

# not .board_cflags-: sDDF common.mk names its own stamp so and its rule removes .board_cflags-*
CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

$(IMAGES): libsddf_util_debug.a

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) --vcpus $(X2_VCPUS) $(if $(X2_VCPU_CPUS),--vcpu-cpus $(X2_VCPU_CPUS)) $(if $(X2_VCPU0_CPU),--vcpu0-cpu $(X2_VCPU0_CPU)) $(if $(X2_VMM_CPU),--vmm-cpu $(X2_VMM_CPU)) $(if $(X2_DRIVERS_CPU),--drivers-cpu $(X2_DRIVERS_CPU))
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .device_resources=blk_driver_device_resources.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_driver_config=blk_driver.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_virt_config=blk_virt.data blk_virt.elf
	$(OBJCOPY) --update-section .blk_client_config=blk_client_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .device_resources=serial_driver_device_resources.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_driver_config=serial_driver_config.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_virt_rx_config=serial_virt_rx.data serial_virt_rx.elf
	$(OBJCOPY) --update-section .serial_virt_tx_config=serial_virt_tx.data serial_virt_tx.elf
	$(OBJCOPY) --update-section .serial_client_config=serial_client_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .vmm_config=vmm_CLIENT_VMM.data client_vmm.elf
	$(OBJCOPY) --update-section .device_resources=eth_driver_device_resources.data eth_driver.elf
	$(OBJCOPY) --update-section .net_driver_config=net_driver.data eth_driver.elf
	$(OBJCOPY) --update-section .net_virt_rx_config=net_virt_rx.data network_virt_rx.elf
	$(OBJCOPY) --update-section .net_virt_tx_config=net_virt_tx.data network_virt_tx.elf
	$(OBJCOPY) --update-section .net_copy_config=net_copy_client0_net_copier.data network_copy.elf network_copy.elf
	$(OBJCOPY) --update-section .net_client_config=net_client_CLIENT_VMM.data client_vmm.elf

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

.PHONY: client_vm
client_vm:
	mkdir -p client_vm

# Test helper for the guest (the image has no taskset): a static Linux binary in /root
X2_GUEST_CC ?= x86_64-linux-gnu-gcc
client_vm/x2load: $(X2_SRC)/guest/x2load.c |client_vm
	$(X2_GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

client_vm/rootfs.cpio.gz: ${INITRD} $(CLIENT_VM_USERLEVEL_INIT) client_vm/x2load |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ \
		--startup $(CLIENT_VM_USERLEVEL_INIT) --home client_vm/x2load

client_vm/vm_dsdt.aml: $(CLIENT_VM)/virtio_pci_dsdt.dsl |client_vm
	$(IASL) -p $@ $^ >/dev/null

# The VMM has one thread per VCPU: its sources need libvmm's per-thread IPC buffer header first
client_vm/vmm.o: $(X2_SRC)/client_vmm.c $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/images.o: $(LIBVMM)/tools/package_guest_images.S ${LINUX} $(CHECK_FLAGS_BOARD_MD5) \
	                client_vm/vm_dsdt.aml client_vm/rootfs.cpio.gz
	$(CC) -c -g3 -x assembler-with-cpp \
		-DGUEST_KERNEL_IMAGE_PATH=\"${LINUX}\" \
		-DGUEST_DSDT_AML_PATH=\"client_vm/vm_dsdt.aml\" \
		-DGUEST_INITRD_IMAGE_PATH=\"client_vm/rootfs.cpio.gz\" \
		-target $(TARGET) \
		$(LIBVMM)/tools/package_guest_images.S -o $@

client_vmm.elf: client_vm/vmm.o client_vm/images.o libvmm.a |client_vm
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# header dependencies of the client_vm/*.o objects built here (as manager/sys/m1.mk, 788bff5): the toolchain's
# -MD writes client_vm/<obj>.d; without reading it a libvmm or sDDF patch that changes a structure leaves these
# objects with the old layout next to a libvmm.a with the new one. -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o client_vm/vmm.o
