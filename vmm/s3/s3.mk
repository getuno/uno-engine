#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm S3: snapshots of a guest with several VCPUs on Intel VT-x. The S2 build (s2/s2.mk) with
# the S3 VMM (s3/client_vmm.c, s3/snapshot.c: one VMM thread per VCPU as X2), S1's VMM-owned guest
# RAM mapping and lazy restore (s1/npt.c, s1/guest_ram_lazy.c), the system description s3/meta.py
# (X2's VCPU threads + S1's store), the S3 SDK (X1 kernel + KernelX86VTXSnapshot + KernelMaxNumNodes,
# Microkit tool with X2's and S1's patches + x86 capDL initialiser) and libvmm = X2-vmx tree +
# s3/patches/libvmm. x2load (X2's guest helper) is in the guest's /root. Invoked by the top-level
# Makefile (make s3), not directly. Runs in BUILD_DIR.
# D2 (make d2-s3, docs/D2_REPORT.md): with D2_SRC set, the VMM also has the VM generation ID device
# (d2/vmgenid.c, -DUNO_D2_VMGENID), the DSDT is d2/dsdt.dsl and the guest's /root has D2_PROBE too.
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
METAPROGRAM := $(S3_SRC)/meta.py

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_vtx

SYSTEM_FILE := s3.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

include ${SDDF}/tools/make/board/common.mk

CLIENT_VM_USERLEVEL_INIT ?= blk_client_init net_client_init
CLIENT_VM_USERLEVEL_HOME :=

vpath %.c $(SDDF) $(LIBVMM) $(S3_SRC) $(S1_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	  -DGUEST_MAX_NUM_VCPUS=8UL \
	  -DS3_NUM_VCPUS=$(S3_VCPUS) \
	  $(S3_CFLAGS) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(LIBVMM)/include

# uno-vmm S4: the guest's CPU profile (cpuprof/, docs/SNAPSHOT_CPU_PROFILE.md): the table of the profiles
# this VMM knows (generated from cpuprof/profiles) and the build default
CPUPROF_SRC ?= $(S1_SRC)/../cpuprof
UNO_CPU_PROFILE ?= intel-bdw-v1
CFLAGS += -DUNO_CPU_PROFILE=\"$(UNO_CPU_PROFILE)\" -I$(CPUPROF_SRC)

ifneq ($(D2_SRC),)
GUEST_DSDT := $(D2_SRC)/dsdt.dsl
GUEST_HOME := $(D2_PROBE)
D2_OBJS := client_vm/vmgenid.o
D2_HDRS := $(D2_SRC)/vmgenid.h
CFLAGS += -DUNO_D2_VMGENID $(D2_CFLAGS)
else
GUEST_DSDT := $(CLIENT_VM)/virtio_pci_dsdt.dsl
GUEST_HOME :=
D2_OBJS :=
D2_HDRS :=
endif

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
		--output . --sdf $(SYSTEM_FILE) --vcpus $(S3_VCPUS) $(if $(S3_VCPU_CPUS),--vcpu-cpus $(S3_VCPU_CPUS))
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

# X2's test helper for the guest (CPU hotplug, load on every CPU, TSC across CPUs): static, in /root
X2_GUEST_CC ?= x86_64-linux-gnu-gcc
client_vm/x2load: $(X2_SRC)/guest/x2load.c |client_vm
	$(X2_GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

# uno-vmm S4: CPUID as the guest sees it (test (a), scripts/s1/s1_run.py cpuid): static, in /root
S4_GUEST_CC ?= x86_64-linux-gnu-gcc
client_vm/cpuiddump: $(CPUPROF_SRC)/guest/cpuiddump.c |client_vm
	$(S4_GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

client_vm/rootfs.cpio.gz: ${INITRD} $(CLIENT_VM_USERLEVEL_INIT) client_vm/x2load client_vm/cpuiddump $(GUEST_HOME) |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ \
		--startup $(CLIENT_VM_USERLEVEL_INIT) --home client_vm/x2load client_vm/cpuiddump $(GUEST_HOME)

client_vm/vm_dsdt.aml: $(GUEST_DSDT) |client_vm
	$(IASL) -p $@ $^ >/dev/null

S1_HDRS := $(CPUPROF_SRC)/cpu_profile.h $(S1_SRC)/snapshot_profile.h $(S1_SRC)/tsc_plan.h $(S3_SRC)/snapshot.h $(S2_SRC)/snapshot.h $(S1_SRC)/snapshot.h $(S1_SRC)/npt.h $(LIBVMM)/include/libvmm/arch/x86_64/snapshot.h \
	   $(LIBVMM)/include/libvmm/arch/x86_64/smp.h $(D2_HDRS)

# The VMM has one thread per VCPU: all its sources need libvmm's per-thread IPC buffer header first
client_vm/vmm.o: $(S3_SRC)/client_vmm.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/snapshot.o: $(S3_SRC)/snapshot.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/npt.o: $(S1_SRC)/npt.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

# replaces libvmm's guest_ram.o (linked before libvmm.a, so that member is never pulled in)
client_vm/guest_ram_lazy.o: $(S1_SRC)/guest_ram_lazy.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/images.o: $(LIBVMM)/tools/package_guest_images.S ${LINUX} $(CHECK_FLAGS_BOARD_MD5) \
	                client_vm/vm_dsdt.aml client_vm/rootfs.cpio.gz
	$(CC) -c -g3 -x assembler-with-cpp \
		-DGUEST_KERNEL_IMAGE_PATH=\"${LINUX}\" \
		-DGUEST_DSDT_AML_PATH=\"client_vm/vm_dsdt.aml\" \
		-DGUEST_INITRD_IMAGE_PATH=\"client_vm/rootfs.cpio.gz\" \
		-target $(TARGET) \
		$(LIBVMM)/tools/package_guest_images.S -o $@

client_vm/vmgenid.o: $(D2_SRC)/vmgenid.c $(D2_SRC)/vmgenid.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/cpu_profiles_gen.c: $(CPUPROF_SRC)/gen.py $(S1_SRC)/../scripts/s1/s1fmt.py $(wildcard $(CPUPROF_SRC)/profiles/*.profile) |client_vm
	$(PYTHON) $(CPUPROF_SRC)/gen.py --out $@

client_vm/cpu_profiles_gen.o: client_vm/cpu_profiles_gen.c $(CPUPROF_SRC)/cpu_profile.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/cpu_profile.o: $(CPUPROF_SRC)/cpu_profile.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/snapshot_profile.o: $(S1_SRC)/snapshot_profile.c $(S1_HDRS) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

S1_OBJS := client_vm/vmm.o client_vm/snapshot.o client_vm/cpu_profile.o client_vm/cpu_profiles_gen.o client_vm/snapshot_profile.o client_vm/npt.o client_vm/guest_ram_lazy.o $(D2_OBJS)

client_vmm.elf: $(S1_OBJS) client_vm/images.o libvmm.a |client_vm
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# header dependencies of the client_vm/*.o objects built here (as manager/sys/m1.mk, 788bff5): the toolchain's
# -MD writes client_vm/<obj>.d; without reading it a libvmm or sDDF patch that changes a structure leaves these
# objects with the old layout next to a libvmm.a with the new one. -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o $(S1_OBJS)
