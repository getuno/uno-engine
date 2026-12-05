#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm USB-net stand: x1/x1.mk with the net driver replaced by the USB Ethernet PD (usbnet/) and the
# metaprogram usbnet/stand/meta.py. Invoked by the top-level Makefile (make usbnet-intel), not directly.
# Runs in BUILD_DIR. Variables: USBNET_POLICY (ecm|rndis), USBNET_XHCI_BAR, USBNET_XHCI_IRQ, USBNET_CLIENT_MAC,
# USBH_OBJS (the usbh.h implementation; default the null host).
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
METAPROGRAM := $(USBNET_SRC)/stand/meta.py

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_vtx

SYSTEM_FILE := usbnet.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

USBNET_POLICY ?= ecm
USBNET_XHCI_BAR ?= 0xfebf4000
USBNET_XHCI_IRQ ?= 10
USBNET_CLIENT_MAC ?= 52:54:00:12:34:56

include ${SDDF}/tools/make/board/common.mk

CLIENT_VM_USERLEVEL_INIT ?= blk_client_init net_client_init
CLIENT_VM_USERLEVEL_HOME :=

vpath %.c $(SDDF) $(LIBVMM) $(X1_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	  $(X1_CFLAGS) \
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
include $(NET_COMPONENTS)/network_components.mk
include $(USBNET_SRC)/../usb/usbh_xhci.mk
include $(USBNET_SRC)/sddf/usbnet_driver.mk
include $(LIBVMM)/vmm.mk
include $(LIBVMM_TOOLS)/linux/blk/blk_init.mk
include $(LIBVMM_TOOLS)/linux/net/net_init.mk

IMAGES := client_vmm.elf timer_driver.elf blk_driver.elf blk_virt.elf serial_driver.elf serial_virt_tx.elf \
	serial_virt_rx.elf network_virt_rx.elf network_virt_tx.elf usbnet_driver.elf network_copy.elf

CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

$(IMAGES): libsddf_util_debug.a

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) --policy $(USBNET_POLICY) --xhci-bar $(USBNET_XHCI_BAR) \
		--xhci-irq $(USBNET_XHCI_IRQ) --client-mac $(USBNET_CLIENT_MAC)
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
	$(OBJCOPY) --update-section .net_driver_config=net_driver.data usbnet_driver.elf
	$(OBJCOPY) --update-section .usbnet_config=usbnet_config.data usbnet_driver.elf
ifeq ($(USBH_OBJS),usbnet/usbh_null.o)
	$(OBJCOPY) --update-section .usbh_config=usbh_config.data usbnet_driver.elf
else
	$(OBJCOPY) --update-section .usb_driver_config=usb_driver.data usbnet_driver.elf
endif
	$(OBJCOPY) --update-section .timer_client_config=timer_client_usb.data usbnet_driver.elf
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

client_vm/rootfs.cpio.gz: ${INITRD} $(CLIENT_VM_USERLEVEL_INIT) |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ \
		--startup $(CLIENT_VM_USERLEVEL_INIT)

client_vm/vm_dsdt.aml: $(CLIENT_VM)/virtio_pci_dsdt.dsl |client_vm
	$(IASL) -p $@ $^ >/dev/null

client_vm/vmm.o: $(X1_SRC)/client_vmm.c $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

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

CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o client_vm/vmm.o
