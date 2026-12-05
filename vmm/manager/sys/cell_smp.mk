#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm M2: the VMM image for guests with several vCPUs — manager/sys/cell_vmm.c built with
# -DCELL_SMP against libvmm with the X2 patch (build/x2/libvmm: one VMM thread per vCPU), and a
# guest initrd with the agent stand-in (m2agent) and x2load. Invoked by m1.mk in
# $(BUILD_DIR)/cell_smp (its own directory: libvmm objects of this libvmm build go there), not
# directly. Output: cell_vmm_smp.elf.
#
PYTHON ?= python3
SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm
M1_SYS := $(M1_SRC)/sys
GUEST_CC ?= x86_64-linux-gnu-gcc
# QEMU TCG only: local APIC timers of the guest fire at most this often (docs/X2_SMP_DESIGN.md §9)
M2_TICK_MIN_US ?= 20000

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(LIBVMM) $(M1_SYS)

CFLAGS += -Wall -Wno-unused-function -DBOARD_$(MICROKIT_BOARD) -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	-DGUEST_MAX_NUM_VCPUS=8UL -DCELL_SMP -DCELL_TICK_MIN_US=$(M2_TICK_MIN_US) -DCELL_PCI_HIGH \
	-I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit -I$(LIBVMM)/include -I$(M1_SYS)
# M1_VMM_CFLAGS (from m1.mk's command line; -DLIBVMM_SVM_DEADLINE with M1S_DEADLINE=1): every vCPU thread
# passes its own deadline with VMEnter (x2/patches/libvmm/0002)
CFLAGS += $(M1_VMM_CFLAGS)

# uno-ctl 1.3 (V13, docs/V13_VMM_REPORT.md) in the SMP VMM: the console ring, the guest address words and
# the i8042 (POWER action 2). The X2 tree has no \_S5 handler and no CPU profile hooks: no CELL_ACPI_POWER,
# no CELL_CPU_PROFILE. The stock DSDT stays (Linux probes the i8042 from the FADT's PS/2 flag).
V13_SRC := $(M1_ROOT)/v13
CELL_V13_CFLAGS := -DCELL_KBD -I$(V13_SRC)
CELL_V13_OBJS := cell_frame_filter.o cell_i8042.o
CFLAGS += $(CELL_V13_CFLAGS)

include $(SDDF)/util/util.mk
include $(LIBVMM)/vmm.mk

all: cell_vmm_smp.elf

cell_vm:
	mkdir -p cell_vm

cell_vm/x2load: $(X2_SRC)/guest/x2load.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/m2agent: $(M1_SYS)/m2agent.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/rootfs.cpio.gz: $(INITRD) $(M1_SYS)/m2_guest_init cell_vm/x2load cell_vm/m2agent | cell_vm
	$(LIBVMM)/tools/packrootfs $(INITRD) cell_vm/rootfs_staging -o $@ --startup $(M1_SYS)/m2_guest_init \
		--home cell_vm/x2load cell_vm/m2agent

# libvmm's DSDT with the PCI window at 3 GiB, not 1 GiB (gap 4.3, -DCELL_PCI_HIGH: guest RAM above 3 GiB is at 4 GiB)
cell_vm/vm_dsdt.dsl: $(LIBVMM)/examples/virtio_pci/client_vm/x86_64/virtio_pci_dsdt.dsl | cell_vm
	sed -e 's/0x40000000, \/\/ Min/0xC0000000, \/\/ Min/' -e 's/0x4007ffff, \/\/ Max/0xC007ffff, \/\/ Max/' $< > $@
	test "$$(grep -c -e '0xC0000000, // Min' -e '0xC007ffff, // Max' $@)" = 2

cell_vm/vm_dsdt.aml: cell_vm/vm_dsdt.dsl
	$(IASL) -p $@ $^ >/dev/null

IASL ?= iasl

# one thread per vCPU: the VMM's own source needs libvmm's per-thread IPC buffer header first
# M1_VMM_CFLAGS changed since the last build (M1S_DEADLINE, M1S_TCG): the VMM is compiled again
vmm_cflags.stamp: FORCE
	@echo '$(M1_VMM_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(M1_VMM_CFLAGS)' > $@

cell_vmm_smp.o: $(M1_SYS)/cell_vmm.c vmm_cflags.stamp $(M1_SYS)/cell.h $(V13_SRC)/i8042.h $(V13_SRC)/frame_filter.h
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

cell_i8042.o: $(V13_SRC)/i8042.c $(V13_SRC)/i8042.h
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

cell_frame_filter.o: $(V13_SRC)/frame_filter.c $(V13_SRC)/frame_filter.h
	$(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS) -c -o $@ $<

cell_guest_images.o: $(M1_SYS)/cell_guest_images.S $(LINUX) cell_vm/vm_dsdt.aml cell_vm/rootfs.cpio.gz
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DGUEST_KERNEL_IMAGE_PATH=\"$(LINUX)\" \
		-DGUEST_DSDT_AML_PATH=\"cell_vm/vm_dsdt.aml\" -DGUEST_INITRD_IMAGE_PATH=\"cell_vm/rootfs.cpio.gz\" $< -o $@

cell_vmm_smp.elf: cell_vmm_smp.o $(CELL_V13_OBJS) cell_guest_images.o libvmm.a libsddf_util_debug.a $(M1_SYS)/cell.ld \
		$(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib -T$(M1_SYS)/cell.ld cell_vmm_smp.o $(CELL_V13_OBJS) cell_guest_images.o \
		--start-group libvmm.a libsddf_util_debug.a -lmicrokit --end-group -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name vmm --pps 0x3

# header dependencies of the objects built here (as manager/sys/m1.mk: without them a libvmm patch that
# changes a structure leaves these objects with the old layout)
CFLAGS += -MP
-include $(wildcard *.d)

.PRECIOUS: cell_vm cell_vm/rootfs.cpio.gz
.PHONY: all

FORCE:
