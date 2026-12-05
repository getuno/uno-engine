#
# Copyright 2024, UNSW
# Copyright 2026, Uno (uno-vmm)
#
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm X1 for hardware ("X1 without host devices"): VMMs with a Linux guest each, no sDDF
# driver, no host interrupt, output on the framebuffer. Derived from x1/x1.mk: same SDK (board
# x86_64_generic_vtx, build/x1/sdk), same libvmm tree (build/x1/libvmm), same guest kernel and
# base initrd; the initrd gets x1/hw/guest_selftest instead of the virtio start-up scripts.
# Invoked by the top-level Makefile (make x1-hw), not directly. Runs in BUILD_DIR.
#
PYTHON ?= python3
IASL ?= iasl

MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
CLIENT_VM := $(LIBVMM)/examples/virtio_pci/client_vm/x86_64

SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_vtx

SYSTEM_FILE := x1hw.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt

# What is fixed at build time (see x1/hw/meta_hw.py for why the framebuffer address is)
X1HW_RUNS ?= 10
# several VCPUs per guest (uno-vmm X2 on VT-x): needs the X2 libvmm and Microkit tool; the VCPU
# threads on the host cores X1HW_VCPU_CPUS (comma separated, one per VCPU)
X1HW_VCPUS ?= 1
X1HW_VCPU_CPUS ?=
X1HW_FB_PADDR ?= 0xfa000000
X1HW_FB_WIDTH ?= 1024
X1HW_FB_HEIGHT ?= 768
X1HW_FB_PITCH ?= 4096
X1HW_TSC_HZ_FALLBACK ?= 2400000000
# > 0: the VMM with the final verdict resets the machine that many seconds later (vmm_hw.c)
HW_AUTORESET_S ?= 0

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(LIBVMM) $(X1HW_SRC) $(FB_SRC)

CFLAGS += \
	  -Wall \
	  -Wno-unused-function \
	  -DBOARD_$(MICROKIT_BOARD) \
	  -DX1HW_RUNS=$(X1HW_RUNS) \
	  $(if $(filter-out 1,$(X1HW_VCPUS)),-DX1HW_VCPUS=$(X1HW_VCPUS) -DGUEST_MAX_NUM_VCPUS=8UL) \
	  -DX1HW_FB_WIDTH=$(X1HW_FB_WIDTH) -DX1HW_FB_HEIGHT=$(X1HW_FB_HEIGHT) -DX1HW_FB_PITCH=$(X1HW_FB_PITCH) \
	  -DX1HW_TSC_HZ_FALLBACK=$(X1HW_TSC_HZ_FALLBACK)ull \
	  -DHW_AUTORESET_S=$(HW_AUTORESET_S) \
	  $(X1HW_CFLAGS) \
	  -I$(BOARD_DIR)/include \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(LIBVMM)/include

LDFLAGS := -L$(BOARD_DIR)/lib
# sDDF's printf and libc with OUR putchar (vmm_hw.c: screen + debug console) instead of sDDF's
LIBS_VMM := --start-group -lmicrokit -Tmicrokit.ld libx1hw_util.a --end-group
LIBS_IMG := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

include $(SDDF)/util/util.mk
include $(LIBVMM)/vmm.mk

IMAGES := x1hw_vmm.elf x1hw_images.elf x1hw_reset.elf

# not .board_cflags-: sDDF common.mk names its own stamp so and its rule removes .board_cflags-*
CHECK_FLAGS_BOARD_MD5 := .uno_board_cflags-$(shell echo -- $(CFLAGS) $(BOARD) $(MICROKIT_CONFIG) | shasum | sed 's/ *-//')

$(CHECK_FLAGS_BOARD_MD5):
	-rm -f .uno_board_cflags-*
	touch $@

all: ${IMAGE_FILE}

libx1hw_util.a: ${BASE_OBJS_LIBUTIL}
	${RM} $@
	${AR} crv $@ $^
	${RANLIB} $@

client_vm:
	mkdir -p client_vm

# several VCPUs: the self-test's load and interrupt checks use x2load (x2/guest) in /root
X1HW_GUEST_CC ?= x86_64-linux-gnu-gcc
X1HW_HOME := $(if $(filter-out 1,$(X1HW_VCPUS)),client_vm/x2load)
client_vm/x2load: $(X1HW_SRC)/../../x2/guest/x2load.c |client_vm
	$(X1HW_GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

client_vm/rootfs.cpio.gz: ${INITRD} $(X1HW_SRC)/guest_selftest $(X1HW_HOME) |client_vm
	$(LIBVMM)/tools/packrootfs ${INITRD} client_vm/rootfs_staging -o $@ --startup $(X1HW_SRC)/guest_selftest \
		$(if $(X1HW_HOME),--home $(X1HW_HOME))

client_vm/vm_dsdt.aml: $(CLIENT_VM)/virtio_pci_dsdt.dsl |client_vm
	$(IASL) -p $@ $^ >/dev/null

# LIBVMM_SMP_CFLAGS: only the X2 libvmm (X1HW_VCPUS > 1) defines it: the per-thread IPC buffer header
client_vm/vmm_hw.o: $(X1HW_SRC)/vmm_hw.c $(X1HW_SRC)/x1hw.h $(X1HW_SRC)/x1dbg.h $(wildcard $(FB_SRC)/*.h) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

client_vm/fbcon.o: $(FB_SRC)/fbcon.c $(wildcard $(FB_SRC)/*.h) $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/images_pd.o: $(X1HW_SRC)/images_pd.c $(X1HW_SRC)/x1hw.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

client_vm/images.o: $(LIBVMM)/tools/package_guest_images.S ${LINUX} $(CHECK_FLAGS_BOARD_MD5) \
	                client_vm/vm_dsdt.aml client_vm/rootfs.cpio.gz
	$(CC) -c -g3 -x assembler-with-cpp \
		-DGUEST_KERNEL_IMAGE_PATH=\"${LINUX}\" \
		-DGUEST_DSDT_AML_PATH=\"client_vm/vm_dsdt.aml\" \
		-DGUEST_INITRD_IMAGE_PATH=\"client_vm/rootfs.cpio.gz\" \
		-target $(TARGET) \
		$(LIBVMM)/tools/package_guest_images.S -o $@

# vmm_hw.o comes before libvmm.a: its get_host_tsc_hz() is the one that gets linked (vmm_hw.c)
x1hw_vmm.elf: client_vm/vmm_hw.o client_vm/fbcon.o libvmm.a libx1hw_util.a
	$(LD) $(LDFLAGS) client_vm/vmm_hw.o client_vm/fbcon.o libvmm.a $(LIBS_VMM) -o $@

client_vm/reset_pd.o: $(X1HW_SRC)/reset_pd.c $(X1HW_SRC)/x1hw.h $(CHECK_FLAGS_BOARD_MD5) |client_vm
	$(CC) $(CFLAGS) -c -o $@ $<

# part of the system only with HW_AUTORESET_S > 0 (meta_hw.py); built always
x1hw_reset.elf: client_vm/reset_pd.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) client_vm/reset_pd.o $(LIBS_IMG) -o $@

x1hw_images.elf: client_vm/images_pd.o client_vm/images.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) client_vm/images_pd.o client_vm/images.o $(LIBS_IMG) -o $@

$(SYSTEM_FILE): $(X1HW_SRC)/meta_hw.py $(X1HW_SRC)/x1hw.h ${LINUX} client_vm/rootfs.cpio.gz client_vm/vm_dsdt.aml $(CHECK_FLAGS_BOARD_MD5)
	$(PYTHON) $(X1HW_SRC)/meta_hw.py --header $(X1HW_SRC)/x1hw.h --runs $(X1HW_RUNS) --fb-paddr $(X1HW_FB_PADDR) \
		--vcpus $(X1HW_VCPUS) $(if $(X1HW_VCPU_CPUS),--vcpu-cpus $(X1HW_VCPU_CPUS)) \
		--images ${LINUX} client_vm/rootfs.cpio.gz client_vm/vm_dsdt.aml --autoreset $(HW_AUTORESET_S) --output $@

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

# header dependencies of the client_vm/*.o objects built here (as manager/sys/m1.mk, 788bff5): the toolchain's
# -MD writes client_vm/<obj>.d; without reading it a libvmm or sDDF patch that changes a structure leaves these
# objects with the old layout next to a libvmm.a with the new one. -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard client_vm/*.d)

.PRECIOUS: client_vm client_vm/rootfs.cpio.gz client_vm/images.o
