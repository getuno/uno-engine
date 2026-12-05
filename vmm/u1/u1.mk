#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm U1 (docs/U1_UNIFIED_VMM.md): s1/s1.mk (the S1 VMM build: snapshots, VMM-owned NPT, CPU profile)
# with the U1 VMM (u1/client_vmm.c) and the D1 devices (d1/devices.c, d1/memplug.c), the D1 DSDT, the D1
# guest kernel and the exec agent in the initrd (D1_AGENT, built by the top-level Makefile; D1_AGENT_OLD = the
# pre-I1 agent for U1 §7 item 6, /root/uno-agent-old, started by the check instead of the real one), libvmm = D1's
# tree (V5a + s1 + s4 + s5 + d1 patches), the S1 SDK. The hot-plug caps of memplug sit in cspace slots 4/5
# (u1/meta.py). Invoked by the top-level Makefile (make u1), not directly. Runs in BUILD_DIR.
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
METAPROGRAM := $(U1_SRC)/meta.py

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm

SYSTEM_FILE := u1.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

CLIENT_VM_USERLEVEL_INIT ?= blk_client_init net_client_init
CLIENT_VM_USERLEVEL_HOME :=

vpath %.c $(SDDF) $(LIBVMM) $(S1_SRC) $(D1_SRC) $(U1_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	  $(S1_CFLAGS) \
	  -DUNO_U1 -DS1_PCI_MAX_DEVS=16 -DMEMPLUG_SLOT_FRAMES=4 -DMEMPLUG_SLOT_UNTYPED=5 -DMEMPLUG_VADDR=0x140000000ul \
	  -I$(S1_SRC) -I$(D1_SRC) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(LIBVMM)/include

# uno-vmm S4: the guest's CPU profile (cpuprof/, docs/SNAPSHOT_CPU_PROFILE.md): the table of the profiles
# this VMM knows (generated from cpuprof/profiles) and the build default
CPUPROF_SRC ?= $(S1_SRC)/../cpuprof
UNO_CPU_PROFILE ?= amd-zen4-v1
CFLAGS += -DUNO_CPU_PROFILE=\"$(UNO_CPU_PROFILE)\" -I$(CPUPROF_SRC)

GUEST_DSDT := $(D1_SRC)/dsdt.dsl
GUEST_HOME := $(D1_AGENT) $(D1_AGENT_OLD)
D2_OBJS :=
D2_HDRS :=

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
		--output . --sdf $(SYSTEM_FILE)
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

# uno-vmm S4: CPUID as the guest sees it (test (a), scripts/s1/s1_run.py cpuid): static, in /root
S4_GUEST_CC ?= x86_64-linux-gnu-gcc
client_vm/cpuiddump: $(CPUPROF_SRC)/guest/cpuiddump.c |client_vm
	$(S4_GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

client_vm/rootfs.cpio.gz: ${INITRD} $(CLIENT_VM_USERLEVEL_INIT) client_vm/cpuiddump $(GUEST_HOME) |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ \
		--startup $(CLIENT_VM_USERLEVEL_INIT) --home client_vm/cpuiddump $(GUEST_HOME)

client_vm/vm_dsdt.aml: $(GUEST_DSDT) |client_vm
	$(IASL) -p $@ $^ >/dev/null

S1_HDRS := $(CPUPROF_SRC)/cpu_profile.h $(S1_SRC)/snapshot_profile.h $(S1_SRC)/tsc_plan.h $(S1_SRC)/snapshot.h $(S1_SRC)/npt.h $(LIBVMM)/include/libvmm/arch/x86_64/snapshot.h \
	$(wildcard $(D1_SRC)/*.h) $(LIBVMM)/include/libvmm/arch/x86_64/acpi.h $(wildcard $(LIBVMM)/include/libvmm/virtio/*.h)

client_vm/vmm.o: $(U1_SRC)/client_vmm.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/devices.o: $(D1_SRC)/devices.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/memplug.o: $(D1_SRC)/memplug.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/snapshot.o: $(S1_SRC)/snapshot.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/npt.o: $(S1_SRC)/npt.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

# replaces libvmm's guest_ram.o (linked before libvmm.a, so that member is never pulled in)
client_vm/guest_ram_lazy.o: $(S1_SRC)/guest_ram_lazy.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/images.o: $(LIBVMM)/tools/package_guest_images.S ${LINUX} $(CHECK_FLAGS_BOARD_MD5) \
	                client_vm/vm_dsdt.aml client_vm/rootfs.cpio.gz
	$(CC) -c -g3 -x assembler-with-cpp \
		-DGUEST_KERNEL_IMAGE_PATH=\"${LINUX}\" \
		-DGUEST_DSDT_AML_PATH=\"client_vm/vm_dsdt.aml\" \
		-DGUEST_INITRD_IMAGE_PATH=\"client_vm/rootfs.cpio.gz\" \
		-target $(TARGET) \
		$(LIBVMM)/tools/package_guest_images.S -o $@

client_vm/cpu_profiles_gen.c: $(CPUPROF_SRC)/gen.py $(S1_SRC)/../scripts/s1/s1fmt.py $(wildcard $(CPUPROF_SRC)/profiles/*.profile) |client_vm
	$(PYTHON) $(CPUPROF_SRC)/gen.py --out $@

client_vm/cpu_profiles_gen.o: client_vm/cpu_profiles_gen.c $(CPUPROF_SRC)/cpu_profile.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/cpu_profile.o: $(CPUPROF_SRC)/cpu_profile.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/snapshot_profile.o: $(S1_SRC)/snapshot_profile.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

S1_OBJS := client_vm/vmm.o client_vm/devices.o client_vm/memplug.o client_vm/snapshot.o client_vm/cpu_profile.o client_vm/cpu_profiles_gen.o client_vm/snapshot_profile.o client_vm/npt.o client_vm/guest_ram_lazy.o 

client_vmm.elf: $(S1_OBJS) client_vm/images.o libvmm.a |client_vm
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# header dependencies of the client_vm/*.o objects built here (as manager/sys/m1.mk, 788bff5): the toolchain's
# -MD writes client_vm/<obj>.d; without reading it a libvmm or sDDF patch that changes a structure leaves these
# objects with the old layout next to a libvmm.a with the new one. -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o $(S1_OBJS)
