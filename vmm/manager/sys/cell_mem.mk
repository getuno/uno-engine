#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm B3: the VMM image for guests whose RAM is resized without a reboot (uno-ctl SET_MEM_MAX) —
# manager/sys/cell_vmm.c built with -DCELL_VMEM against libvmm with the D1 patches (virtio-mem) and
# the B3 patch (build/b3/libvmm, scripts/b3/prepare-libvmm.sh), the D1 DSDT (virtio-mem in PCI slot 7,
# GSI 17), the D1 guest kernel (virtio-mem built in) and a guest initrd with the B3 agent (b3agent).
# Invoked by m1.mk in $(BUILD_DIR)/cell_mem (its own directory: libvmm objects of this libvmm build go
# there), not directly. Output: cell_vmm_mem.elf.
#
PYTHON ?= python3
SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm
M1_SYS := $(M1_SRC)/sys
GUEST_CC ?= x86_64-linux-gnu-gcc
# blocks of 2 MiB the virtio-mem device may have: 17 GiB (manager/sel4/mgr/src/backend.rs RAM_MAX)
B3_VMEM_BLOCKS ?= 8704

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(LIBVMM) $(M1_SYS)

CFLAGS += -Wall -Wno-unused-function -DBOARD_$(MICROKIT_BOARD) -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	-DCELL_VMEM -DVIRTIO_MEM_MAX_BLOCKS=$(B3_VMEM_BLOCKS) \
	-I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit -I$(LIBVMM)/include -I$(M1_SYS)
# M1_VMM_CFLAGS (from m1.mk's command line; -DLIBVMM_SVM_DEADLINE with M1S_DEADLINE=1)
CFLAGS += $(M1_VMM_CFLAGS)

# uno-ctl 1.3 (V13, docs/V13_VMM_REPORT.md) in the virtio-mem VMM: the console ring and the guest address
# words always; the ACPI power button, the i8042 and the CPU profile check as in m1.mk (the B3 tree has the
# d1 and s4 patches, not the v13 virtio-net hook: addresses are kept, not enforced).
V13_SRC := $(M1_ROOT)/v13
CPUPROF_SRC := $(M1_ROOT)/cpuprof
UNO_CPU_PROFILE ?= amd-zen4-v1
CELL_V13_CFLAGS := -DCELL_ACPI_POWER -DCELL_KBD -DCELL_CPU_PROFILE -DUNO_CPU_PROFILE=\"$(UNO_CPU_PROFILE)\" \
	-I$(V13_SRC) -I$(CPUPROF_SRC)
CELL_V13_OBJS := cell_frame_filter.o cell_i8042.o cell_cpu_profile.o cell_cpu_profiles_gen.o
CFLAGS += $(CELL_V13_CFLAGS)

include $(SDDF)/util/util.mk
include $(LIBVMM)/vmm.mk

all: cell_vmm_mem.elf

cell_vm:
	mkdir -p cell_vm

cell_vm/b3agent: $(M1_SYS)/b3agent.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/pwrbtn: $(M1_SYS)/pwrbtn.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/rootfs.cpio.gz: $(INITRD) $(M1_SYS)/b3_guest_init cell_vm/b3agent cell_vm/pwrbtn | cell_vm
	$(LIBVMM)/tools/packrootfs $(INITRD) cell_vm/rootfs_staging -o $@ --startup $(M1_SYS)/b3_guest_init \
		--home cell_vm/b3agent cell_vm/pwrbtn

IASL ?= iasl

# the PCI window at 3 GiB (cell.h CELL_VMEM_*: the boot RAM is below it and from 4 GiB)
cell_vm/vm_dsdt.aml: $(D1_SRC)/dsdt.dsl | cell_vm
	$(IASL) -DCELL_VMEM_PCI_HIGH -p $@ $^ >/dev/null

# M1_VMM_CFLAGS changed since the last build (M1S_DEADLINE, M1S_TCG): the VMM is compiled again
vmm_cflags.stamp: FORCE
	@echo '$(M1_VMM_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(M1_VMM_CFLAGS)' > $@

cell_vmm_mem.o: $(M1_SYS)/cell_vmm.c vmm_cflags.stamp $(M1_SYS)/cell.h $(V13_SRC)/i8042.h $(V13_SRC)/frame_filter.h $(CPUPROF_SRC)/cpu_profile.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_i8042.o: $(V13_SRC)/i8042.c $(V13_SRC)/i8042.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_frame_filter.o: $(V13_SRC)/frame_filter.c $(V13_SRC)/frame_filter.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_vm/cpu_profiles_gen.c: $(CPUPROF_SRC)/gen.py $(M1_ROOT)/scripts/s1/s1fmt.py $(wildcard $(CPUPROF_SRC)/profiles/*.profile) | cell_vm
	$(PYTHON) $(CPUPROF_SRC)/gen.py --out $@

cell_cpu_profiles_gen.o: cell_vm/cpu_profiles_gen.c $(CPUPROF_SRC)/cpu_profile.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_cpu_profile.o: $(CPUPROF_SRC)/cpu_profile.c $(CPUPROF_SRC)/cpu_profile.h
	$(CC) $(CFLAGS) -c -o $@ $<

# LINUX is a path (B3_LINUX may point elsewhere for one run): the object follows the path, not only the file's
# time - an older kernel file at another path would otherwise stay linked in
cell_vm/linux.path: FORCE | cell_vm
	@echo '$(LINUX)' | cmp -s - $@ || echo '$(LINUX)' > $@

cell_guest_images.o: $(M1_SYS)/cell_guest_images.S $(LINUX) cell_vm/linux.path cell_vm/vm_dsdt.aml cell_vm/rootfs.cpio.gz
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DGUEST_KERNEL_IMAGE_PATH=\"$(LINUX)\" \
		-DGUEST_DSDT_AML_PATH=\"cell_vm/vm_dsdt.aml\" -DGUEST_INITRD_IMAGE_PATH=\"cell_vm/rootfs.cpio.gz\" $< -o $@

cell_vmm_mem.elf: cell_vmm_mem.o $(CELL_V13_OBJS) cell_guest_images.o libvmm.a libsddf_util_debug.a $(M1_SYS)/cell.ld \
		$(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib -T$(M1_SYS)/cell.ld cell_vmm_mem.o $(CELL_V13_OBJS) cell_guest_images.o \
		--start-group libvmm.a libsddf_util_debug.a -lmicrokit --end-group -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name vmm --pps 0x3

# header dependencies of the objects built here (as manager/sys/m1.mk: without them a libvmm patch that
# changes a structure leaves these objects with the old layout)
CFLAGS += -MP
-include $(wildcard *.d)

.PRECIOUS: cell_vm cell_vm/rootfs.cpio.gz
.PHONY: all FORCE
FORCE:
