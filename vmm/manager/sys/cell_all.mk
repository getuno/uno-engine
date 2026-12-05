#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm CELLALL (docs/CELL_VMM_ALL.md): ONE cell VMM image with everything a product VM needs at once —
# virtio-blk and virtio-net on PCI (R2/R4 ring windows), SAVE/RESTORE (C5/R5) of a VM with several vCPUs and
# plugged memory, the VM generation ID (D2, gap 4.1), several vCPUs and SET_VCPUS (X2/M2), virtio-mem and
# SET_MEM_MAX (D1/B3), the ACPI power button (V13), the CMOS wall clock (rtc) and the TSC calibration fix
# (eubk-tsc). manager/sys/cell_vmm.c built with -DCELL_ALL against the CELLALL libvmm tree
# (scripts/cellall/prepare-libvmm.sh -> build/cellall/libvmm), the product guest kernel (M1S_G41=1) and an initrd
# with guest_init + m2agent + x2load + b3agent + pwrbtn. Invoked by m1.mk in $(BUILD_DIR)/cell_all (its own
# directory: the libvmm objects of this tree go there), not directly. Output: cell_vmm_all.elf, which m1.mk links
# in as IMAGE_VMM (M1S_CELLALL=1).
#
# Written 11.11.2026 in light mode on the dev machine: NOT BUILT YET.
#
PYTHON ?= python3
SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm
M1_SYS := $(M1_SRC)/sys
GUEST_CC ?= x86_64-linux-gnu-gcc
# QEMU TCG only: local APIC timers of the guest fire at most this often (docs/X2_SMP_DESIGN.md §9; as cell_smp.mk)
M2_TICK_MIN_US ?= 20000
# blocks of 2 MiB the virtio-mem device may have (as cell_mem.mk)
B3_VMEM_BLOCKS ?= 8704
UNO_CPU_PROFILE ?= amd-zen4-v1
IASL ?= iasl

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(LIBVMM) $(M1_SYS)

V13_SRC := $(M1_ROOT)/v13
CPUPROF_SRC := $(M1_ROOT)/cpuprof
S1_SRC := $(M1_ROOT)/s1
D2_SRC := $(M1_ROOT)/d2
RING_SRC := $(M1_SRC)/ring

CFLAGS += -Wall -Wno-unused-function -DBOARD_$(MICROKIT_BOARD) -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	-I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit -I$(LIBVMM)/include -I$(M1_SYS)
# M1_VMM_CFLAGS (from m1.mk's command line: -DLIBVMM_SVM_DEADLINE with M1S_DEADLINE=1, -DCELL_QEMU_TCG with M1S_TCG=1)
CFLAGS += $(M1_VMM_CFLAGS)
# the parts: SMP (cell_smp.mk), virtio-mem (cell_mem.mk), uno-ctl 1.3 + C5 + R2/R4 + gap 4.1 (m1.mk, M1_V13=1 M1_G41=1)
CELL_ALL_CFLAGS := -DCELL_ALL -DGUEST_MAX_NUM_VCPUS=8UL -DCELL_SMP -DCELL_TICK_MIN_US=$(M2_TICK_MIN_US) -DCELL_PCI_HIGH \
	-DCELL_VMEM -DVIRTIO_MEM_MAX_BLOCKS=$(B3_VMEM_BLOCKS) \
	-DCELL_ACPI_POWER -DCELL_KBD -DCELL_CPU_PROFILE -DCELL_NET_FILTER -DCELL_COW -DUNO_CPU_PROFILE=\"$(UNO_CPU_PROFILE)\" \
	-DCELL_SNAP -DS1_SMP -DCELL_DISK -DCELL_NET -DCELL_G41 -DCELL_VMGENID \
	-I$(V13_SRC) -I$(CPUPROF_SRC) -I$(S1_SRC) -I$(D2_SRC) -I$(RING_SRC)
CFLAGS += $(CELL_ALL_CFLAGS)
# the S1 records of this image (records 12-14 per vCPU, s1/snapshot.h S1_SMP): its own ABI string, so a snapshot of
# the single-vCPU VMM is never restored here, nor one of this image there
CELL_SNAP_CFLAGS := -DS1_MIN_VIRTIO=0 '-DS1_VMM_ABI="uno-vmm m1-cell svm smp 1"'

# one VMM thread per vCPU (X2): every object of this image is compiled with libvmm's per-thread IPC buffer header
# first (LIBVMM_SMP_CFLAGS comes from the X2 vmm.mk, included below: expanded in the recipes, as cell_smp.mk)
CELL_CC = $(CC) $(CFLAGS) $(LIBVMM_SMP_CFLAGS)

CELL_ALL_OBJS := cell_vmm_all.o cell_disk.o cell_net.o cell_vmgenid.o cell_i8042.o cell_frame_filter.o \
	cell_cpu_profile.o cell_cpu_profiles_gen.o cell_snapshot.o cell_snapshot_profile.o cell_npt.o

include $(SDDF)/util/util.mk
include $(LIBVMM)/vmm.mk

all: cell_vmm_all.elf

cell_vm:
	mkdir -p cell_vm

cell_vm/x2load: $(X2_SRC)/guest/x2load.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/m2agent: $(M1_SYS)/m2agent.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/b3agent: $(M1_SYS)/b3agent.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/pwrbtn: $(M1_SYS)/pwrbtn.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

# the plain VMM's guest_init (its "uno-all" case starts m2agent and b3agent on uno_all=1; R2-R5 tasks as before)
CELL_ALL_HOME := cell_vm/m2agent cell_vm/x2load cell_vm/b3agent cell_vm/pwrbtn
cell_vm/rootfs.cpio.gz: $(INITRD) $(M1_SYS)/guest_init $(CELL_ALL_HOME) | cell_vm
	$(LIBVMM)/tools/packrootfs $(INITRD) cell_vm/rootfs_staging -o $@ --startup $(M1_SYS)/guest_init \
		--home $(CELL_ALL_HOME)

# the plain VMM's DSDT (PCI window at 3 GiB, GED power button, i8042) with the VM generation ID and virtio-mem's slot 7
cell_vm/vm_dsdt.aml: $(M1_SYS)/cell_dsdt.dsl | cell_vm
	$(IASL) -DCELL_VMGENID -DCELL_VMEM_SLOT -p $@ $< >/dev/null

# M1_VMM_CFLAGS changed since the last build (M1S_DEADLINE, M1S_TCG): the VMM is compiled again
vmm_cflags.stamp: FORCE
	@echo '$(M1_VMM_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(M1_VMM_CFLAGS)' > $@

# LINUX is a path: the object follows the path, not only the file's time (as cell_mem.mk)
cell_vm/linux.path: FORCE | cell_vm
	@echo '$(LINUX)' | cmp -s - $@ 2>/dev/null || echo '$(LINUX)' > $@

cell_vmm_all.o: $(M1_SYS)/cell_vmm.c vmm_cflags.stamp $(M1_SYS)/cell.h $(M1_SYS)/cell_disk.h $(M1_SYS)/cell_net.h \
		$(V13_SRC)/i8042.h $(V13_SRC)/frame_filter.h $(S1_SRC)/snapshot.h $(S1_SRC)/snapshot_profile.h $(S1_SRC)/tsc_plan.h \
		$(M1_SYS)/cell_npt.h $(D2_SRC)/vmgenid.h $(CPUPROF_SRC)/cpu_profile.h
	$(CELL_CC) -c -o $@ $<

cell_disk.o: $(M1_SYS)/cell_disk.c $(M1_SYS)/cell_disk.h $(M1_SYS)/cell.h $(RING_SRC)/uno_ring.h vmm_cflags.stamp
	$(CELL_CC) -c -o $@ $<

cell_net.o: $(M1_SYS)/cell_net.c $(M1_SYS)/cell_net.h $(M1_SYS)/cell.h $(RING_SRC)/uno_ring.h $(V13_SRC)/frame_filter.h vmm_cflags.stamp
	$(CELL_CC) -c -o $@ $<

cell_vmgenid.o: $(D2_SRC)/vmgenid.c $(D2_SRC)/vmgenid.h
	$(CELL_CC) -c -o $@ $<

cell_i8042.o: $(V13_SRC)/i8042.c $(V13_SRC)/i8042.h
	$(CELL_CC) -c -o $@ $<

cell_frame_filter.o: $(V13_SRC)/frame_filter.c $(V13_SRC)/frame_filter.h
	$(CELL_CC) -c -o $@ $<

cell_vm/cpu_profiles_gen.c: $(CPUPROF_SRC)/gen.py $(M1_ROOT)/scripts/s1/s1fmt.py $(wildcard $(CPUPROF_SRC)/profiles/*.profile) | cell_vm
	$(PYTHON) $(CPUPROF_SRC)/gen.py --out $@

cell_cpu_profiles_gen.o: cell_vm/cpu_profiles_gen.c $(CPUPROF_SRC)/cpu_profile.h
	$(CELL_CC) -c -o $@ $<

cell_cpu_profile.o: $(CPUPROF_SRC)/cpu_profile.c $(CPUPROF_SRC)/cpu_profile.h
	$(CELL_CC) -c -o $@ $<

CELL_SNAP_HDRS := $(S1_SRC)/snapshot.h $(S1_SRC)/snapshot_profile.h $(S1_SRC)/tsc_plan.h $(S1_SRC)/npt.h $(CPUPROF_SRC)/cpu_profile.h

cell_snapshot.o: $(S1_SRC)/snapshot.c $(CELL_SNAP_HDRS) vmm_cflags.stamp
	$(CELL_CC) $(CELL_SNAP_CFLAGS) -c -o $@ $<

# the TSC tolerance's default comes from -DCELL_QEMU_TCG (M1_VMM_CFLAGS): rebuilt when M1S_TCG changes (CELL_VMM_ALL §9.6)
cell_snapshot_profile.o: $(S1_SRC)/snapshot_profile.c $(CELL_SNAP_HDRS) $(S1_SRC)/tsc_plan.h vmm_cflags.stamp
	$(CELL_CC) $(CELL_SNAP_CFLAGS) -c -o $@ $<

cell_npt.o: $(M1_SYS)/cell_npt.c $(M1_SYS)/cell_npt.h $(S1_SRC)/npt.h
	$(CELL_CC) -c -o $@ $<

cell_guest_images.o: $(M1_SYS)/cell_guest_images.S $(LINUX) cell_vm/linux.path cell_vm/vm_dsdt.aml cell_vm/rootfs.cpio.gz
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DGUEST_KERNEL_IMAGE_PATH=\"$(LINUX)\" \
		-DGUEST_DSDT_AML_PATH=\"cell_vm/vm_dsdt.aml\" -DGUEST_INITRD_IMAGE_PATH=\"cell_vm/rootfs.cpio.gz\" $< -o $@

# channels 7 and 8 (the disk's and the network's ring notifications, CELL_NOTIFY of m1.mk) as the plain VMM
cell_vmm_all.elf: $(CELL_ALL_OBJS) cell_guest_images.o libvmm.a libsddf_util_debug.a $(M1_SYS)/cell.ld \
		$(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib -T$(M1_SYS)/cell.ld $(CELL_ALL_OBJS) cell_guest_images.o \
		--start-group libvmm.a libsddf_util_debug.a -lmicrokit --end-group -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name vmm --pps 0x3 --notifications 0x180

# header dependencies of the objects built here (as manager/sys/m1.mk)
CFLAGS += -MP
-include $(wildcard *.d)

.PRECIOUS: cell_vm cell_vm/rootfs.cpio.gz
.PHONY: all FORCE
FORCE:
