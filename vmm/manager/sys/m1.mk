#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# uno-vmm M1: the VM manager stand (docs/M1_BACKEND_DESIGN.md). Invoked by the top-level Makefile
# (make m1-sel4), not directly. Runs in BUILD_DIR. Inputs: the M1 SDK (scripts/m1/make-sdk.sh:
# MICROKIT_SDK, M1_SYSROOT), sDDF with the x86_64_generic_svm board (build/v5/libvmm/dep/sddf).
#
PYTHON ?= python3
MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit
SDDF_CUSTOM_LIBC := 1
TOOLCHAIN ?= clang
SUPPORTED_BOARDS := x86_64_generic_svm x86_64_generic_vtx
SYSTEM_FILE := m1.system
IMAGE_FILE := loader.img
REPORT_FILE := report.txt
M1_SYS := $(M1_SRC)/sys

include ${SDDF}/tools/make/board/common.mk

vpath %.c $(SDDF) $(LIBVMM) $(M1_SYS)

CFLAGS += -Wall -Wno-unused-function -DBOARD_$(MICROKIT_BOARD) -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK \
	-I$(BOARD_DIR)/include -I$(SDDF)/include -I$(SDDF)/include/microkit -I$(LIBVMM)/include -I$(M1_SYS)
# M1_VMM_CFLAGS=-DLIBVMM_SVM_DEADLINE (the top-level Makefile's default, M1S_DEADLINE=1): the VMM
# cell passes the guest's deadline with VMEnter (kernel-patches/svm/0012) and asks the manager for
# a timeout only while the VCPU is halted
CFLAGS += $(M1_VMM_CFLAGS)
LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

# P2_PT=1 (uno-vmm P2): the VMM cell can drive a PCI device the manager gives its VM: p1/passthrough.c and
# p1/msix.c built for a cell (P1_CELL: configuration space and MSI host vectors through the manager);
# needs the P1 libvmm tree (pci_register_passthrough_device, lapic_inject_vector, acpi_guest_msi).
# M1_MGR_FEATURES: cargo features of the manager; P2 (AMD-Vi) amd-vi, P3 (VT-d) vt-d. P2_PT_CFLAGS: more
# flags for the cell's passthrough code (P3: -DP1_VTD_IR and the BAR addresses of the Intel reference machine).
M1_MGR_FEATURES ?= $(if $(filter 1,$(P2_PT)),amd-vi)
# docs/X1_G1_HW.md day 3 (M1_QUIET_WAKE=1): the manager holds its lines of a restore off the wake (feature quiet-wake)
ifeq ($(M1_QUIET_WAKE),1)
comma := ,
M1_MGR_FEATURES := $(if $(M1_MGR_FEATURES),$(M1_MGR_FEATURES)$(comma))quiet-wake
endif
# M1_INSTALL=1 (meta.py --tests with 1024, docs/INSTALLER.md): the installer's payload is built into the manager
# (payload.S: the ESP image M1_INSTALL_ESP and the signed system image M1_INSTALL_IMAGE). M1_AB=1 (--tests with 2048,
# docs/AB_STAND.md): the A/B flow. Either gives the manager its disk side of A/B (feature ab: uno-image, uno-abstate).
MGR_PAYLOAD_OBJ :=
M1_RUSTFLAGS_EXTRA :=
ifneq ($(filter 1,$(M1_INSTALL) $(M1_AB)),)
comma := ,
M1_MGR_FEATURES := $(if $(M1_MGR_FEATURES),$(M1_MGR_FEATURES)$(comma))ab
# uno-image's curve25519-dalek picks its "simd" backend for any x86_64; on x86_64-unknown-none with our sysroot that
# crashes rustc 1.99 (SIGILL in LLVM, 26.11). The serial backend is the portable one and builds in seconds.
M1_RUSTFLAGS_EXTRA := --cfg curve25519_dalek_backend=\"serial\"
MGR_PAYLOAD_OBJ := install_payload.o
endif
ifeq ($(M1_INSTALL),1)
install_payload.o: $(M1_SYS)/payload.S $(M1_INSTALL_ESP) $(M1_INSTALL_IMAGE)
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DINSTALL_ESP_PATH=\"$(M1_INSTALL_ESP)\" \
		-DINSTALL_IMAGE_PATH=\"$(M1_INSTALL_IMAGE)\" $< -o $@
else
# A/B only: the empty table (payload() -> None), so the same manager code links.
install_payload.o: $(M1_SYS)/payload.S
	$(CC) -c -x assembler-with-cpp -target $(TARGET) $< -o $@
endif
clobber::
	rm -f install_payload.o
ifeq ($(P2_PT),1)
CELL_PT_CFLAGS := -DP2_PT -DP1_CELL -DP1_MSIX_CH=3 -I$(P1_SRC) $(P2_PT_CFLAGS)
CELL_PT_OBJS := cell_pt_passthrough.o cell_pt_msix.o
CELL_IRQS := 0x78
GUEST_INIT := $(P2_SRC)/guest_init
else
GUEST_INIT := $(M1_SYS)/guest_init
endif

# uno-ctl 1.3 in the cell VMMs (V13, docs/V13_VMM_REPORT.md). Always: the console ring, the guest address
# words and the frame filter's state (v13/frame_filter.c). M1_V13=1 (the M1 stand, whose LIBVMM is the D1
# tree: d1/patches 0001 for \_S5 and the reset register, s4/patches 0001 for the CPU profile hooks): the
# ACPI power button (GED), the i8042 (v13/i8042.c), the CPU profile check (cpuprof/, UNO_CPU_PROFILE =
# the build's default profile), the virtio-net TX hook (v13/patches/libvmm/0001, CELL_NET_FILTER), the DSDT
# with those devices, and the guest's power button helper (manager/sys/pwrbtn.c) in the initrd. P2/P3
# (other libvmm trees) build without M1_V13.
V13_SRC := $(M1_ROOT)/v13
CPUPROF_SRC := $(M1_ROOT)/cpuprof
GUEST_CC ?= x86_64-linux-gnu-gcc
CFLAGS += -I$(V13_SRC)
CELL_V13_OBJS := cell_frame_filter.o
ifeq ($(M1_V13),1)
UNO_CPU_PROFILE ?= amd-zen4-v1
# -DCELL_PCI_HIGH (gap 4.3): cell_dsdt.dsl has the PCI window at 3 GiB, RAM above it goes to 4 GiB (CELL_CAP_RAM_HIGH)
CELL_V13_CFLAGS := -DCELL_ACPI_POWER -DCELL_KBD -DCELL_CPU_PROFILE -DCELL_NET_FILTER -DCELL_COW -DCELL_PCI_HIGH \
	-DUNO_CPU_PROFILE=\"$(UNO_CPU_PROFILE)\" -I$(CPUPROF_SRC)
CELL_V13_OBJS += cell_i8042.o cell_cpu_profile.o cell_cpu_profiles_gen.o
# C5.1 (docs/C5_CELL_SNAPSHOT_DESIGN.md): eager snapshots through the manager's window, in the S1 format
# (s1/snapshot.c with no virtio devices, s1/snapshot_profile.c; cell_npt.c: the manager maps all RAM)
S1_SRC := $(M1_ROOT)/s1
CELL_V13_CFLAGS += -DCELL_SNAP -I$(S1_SRC)
# gap 1.1 (docs/M1_VTX.md): on x86_64_generic_vtx s1/snapshot.c is built with S2's VMX VCPU record; its snapshots and
# the SVM cell's do not mix (another architecture and VMM ABI in the header)
CELL_SNAP_ARCH := $(if $(filter x86_64_generic_vtx,$(MICROKIT_BOARD)),vmx,svm)
# M1_VSOCK=1 (below): the snapshot also has the vsock device and its record — another VMM ABI
CELL_SNAP_CFLAGS := -DS1_MIN_VIRTIO=0 '-DS1_VMM_ABI="uno-vmm m1-cell $(CELL_SNAP_ARCH) 1$(if $(filter 1,$(M1_VSOCK)), vsock)"'
CELL_V13_OBJS += cell_snapshot.o cell_snapshot_profile.o cell_npt.o
# gap 5.1 (docs/SNAP_CELL_51.md): s1/guest_ram_lazy.c in place of libvmm's guest_ram.o (the same three symbols; an
# object named before libvmm.a wins), so that the VMM's own accesses to guest RAM load what a lazy RESTORE has not yet
CELL_V13_OBJS += cell_guest_ram_lazy.o
# R2 of gap 2.3 (docs/RING_CONTRACT_1110.md): virtio-blk on the disk ring window (manager/sys/cell_disk.c);
# the manager gives a VM the window only where the service VM runs (M1S_TESTS=64)
RING_SRC := $(M1_SRC)/ring
CELL_V13_CFLAGS += -DCELL_DISK
CELL_V13_OBJS += cell_disk.o
# R4: virtio-net on the network ring window (manager/sys/cell_net.c, v13/patches/libvmm/0005); channels 7 and 8
CELL_V13_CFLAGS += -DCELL_NET
CELL_V13_OBJS += cell_net.o
CELL_NOTIFY := 0x180
CELL_DSDT := $(M1_SYS)/cell_dsdt.dsl
CELL_HOME := cell_vm/pwrbtn cell_vm/cpuidloop
# docs/X1_G1_HW.md day 2 (M1_QUIET_WAKE=1, the top-level M1S_QUIET_WAKE=1): the plain VMM started for a RESTORE holds
# its console lines until the guest is back (cell_vmm.c CELL_QUIET_WAKE), through a wrap of sddf's _sddf_putchar
ifeq ($(M1_QUIET_WAKE),1)
CELL_V13_CFLAGS += -DCELL_QUIET_WAKE
CELL_VMM_LDFLAGS := --wrap=_sddf_putchar
endif
# Gap 4.1 (M1_G41=1, the top-level M1S_G41=1, docs/GUEST_KERNEL_41.md): LINUX is the product guest kernel; the plain VMM
# gets D2's vmgenid (d2/vmgenid.c, the DSDT's VGEN and GED0) and puts uno_g41=1 on the guest's command line
ifeq ($(M1_G41),1)
CELL_V13_CFLAGS += -DCELL_G41 -DCELL_VMGENID -I$(M1_ROOT)/d2
CELL_V13_OBJS += cell_vmgenid.o
CELL_IASL_FLAGS := -DCELL_VMGENID
endif
# CLONE_IDENTITY §6.4 (M1_VSOCK=1, the top-level M1S_FORK64=1): virtio-vsock in the plain VMM (d1/devices.c with
# -DD1_VSOCK_ONLY, PCI slot 6 / IOAPIC pin 16, the DSDT's _PRT entry with iasl -DCELL_VSOCK) and the guest agent
# (d1/guest/uno-agent.c) in the initrd as /root/uno-agent: a fork's child takes FORK's MAC and IPv4 from it (UXI2).
# The guest kernel needs CONFIG_VIRTIO_VSOCKETS (the product kernel of M1_G41 has it: d1/guest/linux-d1.fragment).
M1_VSOCK ?= 0
ifeq ($(M1_VSOCK),1)
D1_SRC := $(M1_ROOT)/d1
CELL_V13_CFLAGS += -DCELL_VSOCK -I$(D1_SRC)
CELL_V13_OBJS += cell_d1_devices.o
CELL_IASL_FLAGS += -DCELL_VSOCK
CELL_HOME += cell_vm/uno-agent
endif
else
CELL_DSDT := $(LIBVMM)/examples/virtio_pci/client_vm/x86_64/virtio_pci_dsdt.dsl
CELL_HOME :=
endif

include $(SDDF)/util/util.mk
# The timer driver is manager/sys/hpet_timer.c in every M1 build: sDDF's tsc_hpet driver with its two
# lost-interrupt races closed (the file's head; docs/M1_HW.md, "Stand 64"). The rules are sDDF's
# drivers/timer/tsc_hpet/timer_driver.mk with that source; both M1 boards have the tsc_hpet driver.
ifneq ($(TIMER_DRIV_DIR),tsc_hpet)
$(error M1: manager/sys/hpet_timer.c replaces sDDF's tsc_hpet driver, but board $(MICROKIT_BOARD) has $(TIMER_DRIV_DIR))
endif
TIMER_DIR := ${SDDF}/drivers/timer/${TIMER_DRIV_DIR}/
timer_driver.elf: timer/timer_driver.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@
timer/timer_driver.o: CFLAGS+=-I${TIMER_DIR}
timer/timer_driver.o: $(M1_SYS)/hpet_timer.c ${CHECK_FLAGS_BOARD_MD5} $(SDDF_LIBC_INCLUDE)|timer
	${CC} ${CFLAGS} -c -o $@ $<
timer:
	mkdir -p timer
clean::
	rm -rf timer
clobber::
	rm -f timer_driver.elf
include $(LIBVMM)/vmm.mk

# M1_CTL=1: the system has the uno-ctl test controller (meta.py --tests with bit 4, 8 or 16)
# M1_NVME=1 (meta.py --tests with 512, docs/NVME_STAND.md): sDDF's NVMe driver, a PD of its own, the manager its client
# M1_USBNET=1 (meta.py --usb-xhci, docs/USBNET.md §6): the USB network PD «usb» = A's xHCI host + the usbnet class driver
# M1_FILES=1 (meta.py --files <GUID>, docs/V4_USB_FILES.md): the usb PD gets the stick's UNO-FILES partition GUID (.usb_files_config)
# M1_KBD=1 (meta.py --kbd, docs/INSTALLER_KEYBOARD.md): the installer's keyboard PD «kbd» = A's xHCI host (PCI window,
# polled, no 0xCF8) + the HID boot keyboard (usb/kbd_pd.c); key presses to the manager through usb/kbd_ring.h
IMAGES := vm_manager.elf timer_driver.elf $(if $(M1_CTL),controller.elf) $(if $(M1_NVME),blk_driver.elf) \
	$(if $(M1_USBNET),usbnet_driver.elf) $(if $(M1_KBD),kbd_pd.elf) $(if $(M1_KEYS),keys.elf)
ifneq ($(filter 1,$(M1_USBNET) $(M1_KBD)),)
include $(M1_ROOT)/usb/usbh_xhci.mk
endif
ifeq ($(M1_USBNET),1)
# M1_KEYS=1 with it: USB keyboards in the usb PD too (usb/hid_kbd.c, USBNET_HID_KBD), their presses to the PD keys
USBH_OBJS := $(USBH_XHCI_OBJS) $(if $(M1_KEYS),$(USBH_HID_KBD_OBJS)) $(if $(M1_FILES),$(USBH_MSC_OBJS))
USBNET_HID_KBD := $(M1_KEYS)
# M1_FILES=1 with it: the stick's files in the usb PD too (usb/msc.c, usb/files.c; USBNET_FILES)
USBNET_FILES := $(M1_FILES)
include $(M1_ROOT)/usbnet/sddf/usbnet_driver.mk
usbnet_driver.elf: libsddf_util_debug.a
endif
ifeq ($(M1_KBD),1)
kbd_pd.elf: $(USBH_XHCI_OBJS) $(USBH_HID_KBD_OBJS) usbh_xhci/kbd_pd.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@
usbh_xhci/kbd_pd.o: $(M1_ROOT)/usb/kbd_ring.h
clobber::
	rm -f kbd_pd.elf
endif
# M1_KEYS=1 (meta.py --keys, docs/KBD_CHAT.md): the PD «keys» (usb/keys_pd.c + usb/keys_layout.c) — the i8042 and,
# with M1_USBNET, the usb PD's USB keyboards — to text in the UKT1 page (usb/kbd_text.h) for the broker
ifeq ($(M1_KEYS),1)
KEYS_OBJS := keys/keys_pd.o keys/keys_layout.o
keys.elf: $(KEYS_OBJS) libsddf_util_debug.a
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@
keys/%.o: $(M1_ROOT)/usb/%.c $(M1_ROOT)/usb/keys_layout.h $(M1_ROOT)/usb/kbd_text.h $(M1_ROOT)/usb/kbd_ring.h \
		$(M1_ROOT)/usb/hid_kbd.h $(CHECK_FLAGS_BOARD_MD5) | $(SDDF_LIBC_INCLUDE)
	mkdir -p keys
	$(CC) $(CFLAGS) -I$(M1_ROOT)/usb -c -o $@ $<
clean::
	rm -rf keys
clobber::
	rm -f keys.elf
endif
# M1_BROKER=1 (meta.py --spark-broker, docs/USBNET.md §6 step 2): the sDDF net system over the usb PD, the sDDF serial
# system, and Spark's broker PD built elsewhere (M1_BROKER_ELF: Spark's broker, ../spark/cell-system/broker/, BK_SCREEN=0)
ifeq ($(M1_BROKER),1)
ifeq ($(wildcard $(M1_BROKER_ELF)),)
$(error M1_BROKER=1: no broker.elf at M1_BROKER_ELF=$(M1_BROKER_ELF))
endif
IMAGES += broker.elf network_virt_rx.elf network_virt_tx.elf network_copy.elf serial_driver.elf serial_virt_tx.elf
include $(SDDF)/network/components/network_components.mk
include $(SDDF)/drivers/serial/$(UART_DRIV_DIR)/serial_driver.mk
include $(SDDF)/serial/components/serial_components.mk
broker.elf: $(M1_BROKER_ELF)
	cp $< $@
endif
# M1_NIC=e1000e[,r8169] (meta.py --nic, docs/V_LIVE.md §5; with M1_BROKER=1 and M1_USBNET=1): the multiplexer netmux is
# the net system's driver, the usb PD and the PD nic (the laptop's own Ethernet) its ports. (A comma of its own:
# m1.mk's `comma` is set only inside some conditionals — without it "e1000e,r8169" stayed one word and the PD linked
# no driver at all, 27.11, found by E2.)
ifneq ($(M1_NIC),)
IMAGES += netmux.elf nic_pd.elf
nic_comma := ,
NIC_DRIVERS := $(subst $(nic_comma), ,$(M1_NIC))
include $(M1_ROOT)/nic/nic.mk
netmux.elf nic_pd.elf: libsddf_util_debug.a
endif
ifeq ($(M1_NVME),1)
# the rules of sDDF's drivers/blk/nvme/blk_driver.mk, with the object in a directory of its own (as the timer's);
# the tree carries m1v/patches/sddf (the device's memory and IRQ from .device_resources, meta.py packs them)
NVME_DIR := $(SDDF)/drivers/blk/nvme
blk_driver.elf: nvme/blk_driver.o libsddf_util_debug.a
	$(LD) $(LDFLAGS) $< $(LIBS) -o $@
# M1_NVME_DEV=any: the driver finds the first NVMe class device itself (the PCI window, docs/PCI_WINDOW.md);
# M1_NVME_MSI_VECTOR=0x3b: it programs the device's MSI with that CPU vector instead of using the INTx pin
nvme/blk_driver.o: CFLAGS+=-I$(NVME_DIR) -DNVME_PCI_DEV=$(if $(filter any,$(M1_NVME_DEV)),0xFF,$(M1_NVME_DEV)) \
	$(if $(M1_NVME_MSI_VECTOR),-DNVME_MSI_VECTOR=$(M1_NVME_MSI_VECTOR)) $(if $(filter 1,$(M1_NVME_DEBUG)),-DDEBUG_DRIVER)
nvme/blk_driver.o: $(NVME_DIR)/nvme.c $(NVME_DIR)/nvme.h ${CHECK_FLAGS_BOARD_MD5} $(SDDF_LIBC_INCLUDE) | nvme
	$(CC) $(CFLAGS) -c -o $@ $<
nvme:
	mkdir -p nvme
clean::
	rm -rf nvme
clobber::
	rm -f blk_driver.elf
endif
MGR_LIB := target/x86_64-unknown-none/release/libuno_mgr.a
CTL_LIB := target/x86_64-unknown-none/release/libuno_ctl_test.a
# M1_TSC_TOL_PPM: the manager's TSC tolerance of a RESTORE for the cells (cell_config.tsc_tol_ppm,
# docs/TSC_TOLERANCE.md), e.g. 10000 for 1 %; empty = the VMM's default (500 ppm, 1 % with -DCELL_QEMU_TCG).
# The manager reads it at build time (option_env! UNO_TSC_TOL_PPM; cargo rebuilds when it changes).
M1_TSC_TOL_PPM ?=
# M1_FORK_MUTANT=1 (the top-level M1S_FORK_MUTANT=1), test only: the manager leaves a FORK's shared chunks writable
# (option_env! UNO_FORK_MUTANT, manager/sel4/mgr/src/backend.rs)
M1_FORK_MUTANT ?=
# M1_TSC_HANDOVER=0 (the top-level M1S_TSC_HANDOVER=0), a check only: the manager gives the cells no TSC rate, their
# VMMs measure their own (docs/TSC_BARE_METAL.md); option_env! UNO_TSC_HANDOVER, manager/sel4/mgr/src/backend.rs
M1_TSC_HANDOVER ?=
CARGO_M1 := $(if $(M1_TSC_TOL_PPM),UNO_TSC_TOL_PPM=$(M1_TSC_TOL_PPM)) $(if $(M1_FORK_MUTANT),UNO_FORK_MUTANT=1) \
	$(if $(M1_TSC_HANDOVER),UNO_TSC_HANDOVER=$(M1_TSC_HANDOVER)) \
	RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS=$(BOARD_DIR)/include CARGO_TARGET_DIR=$(BUILD_DIR)/target \
	RUSTFLAGS="--sysroot=$(M1_SYSROOT) $(M1_RUSTFLAGS_EXTRA)" cargo build --release --locked --offline --target x86_64-unknown-none

all: $(IMAGE_FILE)

timer_driver.elf: libsddf_util_debug.a

# ---- cell images: libmicrokit programs linked with cell.ld, then prepared like the Microkit tool
# prepares a static PD (name, channel masks). Channels 0 and 1 are protected calls into the manager.
cell_test.o: $(M1_SYS)/cell_test.c $(M1_SYS)/cell.h
	$(CC) $(CFLAGS) -fno-builtin -c -o $@ $<

cell_test.elf: cell_test.o $(M1_SYS)/cell.ld $(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib -T$(M1_SYS)/cell.ld cell_test.o -lmicrokit -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name cell --pps 0x3

# The VMM of a client VM: libvmm (unchanged) + cell_vmm.c; guest kernel, initrd and DSDT in the
# shared read-only part of the image.
IASL ?= iasl
cell_vm:
	mkdir -p cell_vm

cell_vm/pwrbtn: $(M1_SYS)/pwrbtn.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

# docs/X1_G1_HW.md p. 3: the price of a VM exit from the guest (CPUID), the same program under Firecracker
cell_vm/cpuidloop: $(M1_SYS)/cpuidloop.c | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_vm/rootfs.cpio.gz: $(INITRD) $(GUEST_INIT) $(CELL_HOME) vmm_cflags.stamp | cell_vm
	$(LIBVMM)/tools/packrootfs $(INITRD) cell_vm/rootfs_staging -o $@ --startup $(GUEST_INIT) \
		$(if $(CELL_HOME),--home $(CELL_HOME))

cell_vm/vm_dsdt.aml: $(CELL_DSDT) vmm_cflags.stamp | cell_vm
	$(IASL) $(CELL_IASL_FLAGS) -p $@ $(CELL_DSDT) >/dev/null

# M1_VMM_CFLAGS changed since the last build (M1S_DEADLINE, M1S_TCG), or M1_G41: the VMM is compiled again
vmm_cflags.stamp: FORCE
	@echo '$(M1_VMM_CFLAGS) g41=$(M1_G41) vsock=$(M1_VSOCK) quiet=$(M1_QUIET_WAKE)' | cmp -s - $@ 2>/dev/null || \
		echo '$(M1_VMM_CFLAGS) g41=$(M1_G41) vsock=$(M1_VSOCK) quiet=$(M1_QUIET_WAKE)' > $@

# LINUX is a path (M1S_G41 switches it): the object follows the path, not only the file's time (as cell_mem.mk)
cell_vm/linux.path: FORCE | cell_vm
	@echo '$(LINUX)' | cmp -s - $@ 2>/dev/null || echo '$(LINUX)' > $@

cell_vmm.o: $(M1_SYS)/cell_vmm.c vmm_cflags.stamp $(M1_SYS)/cell.h $(M1_SYS)/cell_disk.h $(M1_SYS)/cell_net.h $(V13_SRC)/i8042.h $(V13_SRC)/frame_filter.h \
	$(if $(filter 1,$(M1_V13)),$(M1_ROOT)/s1/snapshot.h) $(if $(filter 1,$(M1_VSOCK)),$(M1_ROOT)/d1/d1.h $(M1_ROOT)/d1/identity_args.h)
	$(CC) $(CFLAGS) $(CELL_PT_CFLAGS) $(CELL_V13_CFLAGS) -c -o $@ $<

cell_disk.o: $(M1_SYS)/cell_disk.c $(M1_SYS)/cell_disk.h $(M1_SYS)/cell.h $(RING_SRC)/uno_ring.h vmm_cflags.stamp
	$(CC) $(CFLAGS) -I$(RING_SRC) -c -o $@ $<

cell_net.o: $(M1_SYS)/cell_net.c $(M1_SYS)/cell_net.h $(M1_SYS)/cell.h $(RING_SRC)/uno_ring.h $(V13_SRC)/frame_filter.h vmm_cflags.stamp
	$(CC) $(CFLAGS) -I$(RING_SRC) -c -o $@ $<

cell_vmgenid.o: $(M1_ROOT)/d2/vmgenid.c $(M1_ROOT)/d2/vmgenid.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_i8042.o: $(V13_SRC)/i8042.c $(V13_SRC)/i8042.h
	$(CC) $(CFLAGS) -c -o $@ $<

cell_frame_filter.o: $(V13_SRC)/frame_filter.c $(V13_SRC)/frame_filter.h
	$(CC) $(CFLAGS) -c -o $@ $<

# the CPU profiles this VMM knows (as s1/s1.mk)
cell_vm/cpu_profiles_gen.c: $(CPUPROF_SRC)/gen.py $(M1_ROOT)/scripts/s1/s1fmt.py $(wildcard $(CPUPROF_SRC)/profiles/*.profile) | cell_vm
	$(PYTHON) $(CPUPROF_SRC)/gen.py --out $@

cell_cpu_profiles_gen.o: cell_vm/cpu_profiles_gen.c $(CPUPROF_SRC)/cpu_profile.h
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) -c -o $@ $<

cell_cpu_profile.o: $(CPUPROF_SRC)/cpu_profile.c $(CPUPROF_SRC)/cpu_profile.h
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) -c -o $@ $<

CELL_SNAP_HDRS := $(S1_SRC)/snapshot.h $(S1_SRC)/snapshot_profile.h $(S1_SRC)/tsc_plan.h $(S1_SRC)/npt.h $(CPUPROF_SRC)/cpu_profile.h

cell_snapshot.o: $(S1_SRC)/snapshot.c $(CELL_SNAP_HDRS) vmm_cflags.stamp
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) $(CELL_SNAP_CFLAGS) -c -o $@ $<

cell_snapshot_profile.o: $(S1_SRC)/snapshot_profile.c $(CELL_SNAP_HDRS) $(S1_SRC)/tsc_plan.h vmm_cflags.stamp
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) $(CELL_SNAP_CFLAGS) -c -o $@ $<

cell_npt.o: $(M1_SYS)/cell_npt.c $(M1_SYS)/cell_npt.h $(S1_SRC)/npt.h vmm_cflags.stamp
	$(CC) $(CFLAGS) -I$(S1_SRC) -I$(M1_SYS) -c -o $@ $<

cell_guest_ram_lazy.o: $(S1_SRC)/guest_ram_lazy.c $(CELL_SNAP_HDRS) vmm_cflags.stamp
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) $(CELL_SNAP_CFLAGS) -c -o $@ $<

# CLONE_IDENTITY §6.4 (M1_VSOCK=1): D1's vsock and identity sessions, nothing else of D1 (-DD1_VSOCK_ONLY)
cell_d1_devices.o: $(M1_ROOT)/d1/devices.c $(M1_ROOT)/d1/d1.h $(M1_ROOT)/d1/identity_args.h $(CELL_SNAP_HDRS) vmm_cflags.stamp
	$(CC) $(CFLAGS) $(CELL_V13_CFLAGS) $(CELL_SNAP_CFLAGS) -DD1_VSOCK_ONLY -c -o $@ $<

# the guest agent (exec and identity over vsock), static, as D1/U1 build it
cell_vm/uno-agent: $(M1_ROOT)/d1/guest/uno-agent.c $(M1_ROOT)/d1/identity_args.h | cell_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -o $@ $<

cell_pt_passthrough.o: $(P1_SRC)/passthrough.c $(P1_SRC)/passthrough.h $(P1_SRC)/msix.h
	$(CC) $(CFLAGS) $(CELL_PT_CFLAGS) -c -o $@ $<

cell_pt_msix.o: $(P1_SRC)/msix.c $(P1_SRC)/msix.h $(P1_SRC)/passthrough.h
	$(CC) $(CFLAGS) $(CELL_PT_CFLAGS) -c -o $@ $<

cell_guest_images.o: $(M1_SYS)/cell_guest_images.S $(LINUX) cell_vm/linux.path cell_vm/vm_dsdt.aml cell_vm/rootfs.cpio.gz
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DGUEST_KERNEL_IMAGE_PATH=\"$(LINUX)\" \
		-DGUEST_DSDT_AML_PATH=\"cell_vm/vm_dsdt.aml\" -DGUEST_INITRD_IMAGE_PATH=\"cell_vm/rootfs.cpio.gz\" $< -o $@

cell_vmm.elf: cell_vmm.o $(CELL_PT_OBJS) $(CELL_V13_OBJS) cell_guest_images.o libvmm.a libsddf_util_debug.a $(M1_SYS)/cell.ld $(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib $(CELL_VMM_LDFLAGS) -T$(M1_SYS)/cell.ld cell_vmm.o $(CELL_PT_OBJS) $(CELL_V13_OBJS) cell_guest_images.o \
		--start-group libvmm.a libsddf_util_debug.a -lmicrokit --end-group -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name vmm --pps 0x3 $(if $(CELL_IRQS),--irqs $(CELL_IRQS)) \
		$(if $(CELL_NOTIFY),--notifications $(CELL_NOTIFY))

# M2 (M2_LIBVMM = libvmm with the X2 patch): the VMM for guests with several vCPUs, built in a
# directory of its own (manager/sys/cell_smp.mk); the sub-make decides what is out of date.
ifneq ($(M2_LIBVMM),)
CELL_SMP_ELF := cell_smp/cell_vmm_smp.elf
$(CELL_SMP_ELF): FORCE
	mkdir -p cell_smp
	$(MAKE) -C cell_smp -f $(M1_SYS)/cell_smp.mk cell_vmm_smp.elf MICROKIT_SDK=$(MICROKIT_SDK) \
		MICROKIT_BOARD=$(MICROKIT_BOARD) MICROKIT_CONFIG=$(MICROKIT_CONFIG) BUILD_DIR=$(BUILD_DIR)/cell_smp \
		LIBVMM=$(M2_LIBVMM) SDDF=$(M2_LIBVMM)/dep/sddf LINUX=$(LINUX) INITRD=$(INITRD) M1_SRC=$(M1_SRC) \
		M1_ROOT=$(M1_ROOT) X2_SRC=$(X2_SRC) PYTHON=$(PYTHON) $(if $(M2_TICK_MIN_US),M2_TICK_MIN_US=$(M2_TICK_MIN_US)) \
		"M1_VMM_CFLAGS=$(M1_VMM_CFLAGS)"
endif

# B3 (B3_LIBVMM = libvmm with the D1 and B3 patches): the VMM whose guest's RAM is resized on the
# fly (virtio-mem), built in a directory of its own (manager/sys/cell_mem.mk) with the D1 guest kernel
# (B3_LINUX) and the D1 DSDT.
ifneq ($(B3_LIBVMM),)
CELL_MEM_ELF := cell_mem/cell_vmm_mem.elf
$(CELL_MEM_ELF): FORCE
	mkdir -p cell_mem
	$(MAKE) -C cell_mem -f $(M1_SYS)/cell_mem.mk cell_vmm_mem.elf MICROKIT_SDK=$(MICROKIT_SDK) \
		MICROKIT_BOARD=$(MICROKIT_BOARD) MICROKIT_CONFIG=$(MICROKIT_CONFIG) BUILD_DIR=$(BUILD_DIR)/cell_mem \
		LIBVMM=$(B3_LIBVMM) SDDF=$(B3_LIBVMM)/dep/sddf LINUX=$(B3_LINUX) INITRD=$(INITRD) M1_SRC=$(M1_SRC) \
		M1_ROOT=$(M1_ROOT) D1_SRC=$(D1_SRC) PYTHON=$(PYTHON) "M1_VMM_CFLAGS=$(M1_VMM_CFLAGS)" \
		UNO_CPU_PROFILE=$(UNO_CPU_PROFILE)
endif

# CELLALL (CELLALL_LIBVMM = the CELLALL libvmm tree, scripts/cellall/prepare-libvmm.sh; the top-level M1S_CELLALL=1,
# docs/CELL_VMM_ALL.md): IMAGE_VMM is the one VMM with everything (manager/sys/cell_all.mk: SMP, virtio-mem, snapshots of
# both, vmgenid, disk and network, power button, wall clock), built in a directory of its own, in place of cell_vmm.elf.
# LINUX must be the product guest kernel (M1S_G41=1): virtio-mem, vmgenid and ACPI built in.
ifneq ($(CELLALL_LIBVMM),)
CELL_VMM_ELF := cell_all/cell_vmm_all.elf
$(CELL_VMM_ELF): FORCE
	mkdir -p cell_all
	$(MAKE) -C cell_all -f $(M1_SYS)/cell_all.mk cell_vmm_all.elf MICROKIT_SDK=$(MICROKIT_SDK) \
		MICROKIT_BOARD=$(MICROKIT_BOARD) MICROKIT_CONFIG=$(MICROKIT_CONFIG) BUILD_DIR=$(BUILD_DIR)/cell_all \
		LIBVMM=$(CELLALL_LIBVMM) SDDF=$(CELLALL_LIBVMM)/dep/sddf LINUX=$(LINUX) INITRD=$(INITRD) M1_SRC=$(M1_SRC) \
		M1_ROOT=$(M1_ROOT) X2_SRC=$(M1_ROOT)/x2 PYTHON=$(PYTHON) $(if $(M2_TICK_MIN_US),M2_TICK_MIN_US=$(M2_TICK_MIN_US)) \
		"M1_VMM_CFLAGS=$(M1_VMM_CFLAGS)" UNO_CPU_PROFILE=$(UNO_CPU_PROFILE)
else
CELL_VMM_ELF := cell_vmm.elf
endif

cell_images.o: $(M1_SYS)/images.S cell_test.elf $(CELL_VMM_ELF) $(CELL_SMP_ELF) $(CELL_MEM_ELF) $(if $(M1_SVM),svm_vmm.elf)
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DCELL_TEST_PATH=\"cell_test.elf\" \
		-DCELL_VMM_PATH=\"$(CELL_VMM_ELF)\" $(if $(CELL_SMP_ELF),-DCELL_VMM_SMP_PATH=\"$(CELL_SMP_ELF)\") \
		$(if $(CELL_MEM_ELF),-DCELL_VMM_MEM_PATH=\"$(CELL_MEM_ELF)\") $(if $(M1_SVM),-DCELL_SVM_PATH=\"svm_vmm.elf\") $< -o $@

.PRECIOUS: cell_vm cell_vm/rootfs.cpio.gz

# ---- 2.2, M1_SVM=1 (meta.py --tests 64): the service VM, a Linux VM whose uno-ctl device is the manager's
# window (svm/, docs/UNO_CTL_DRIVER.md). Since R1 of gap 2.3 its VMM is a cell image built into the manager
# (images.S, IMAGE_SVM): the manager builds the cell at start (docs/RING_CONTRACT_1110.md). SVM_LINUX: its kernel (the D1 guest kernel);
# SVM_KMOD: /dev/uno-ctl built for it (scripts/svm/build-module.sh, by the top-level Makefile).
ifeq ($(M1_SVM),1)
SVM_SRC := $(M1_ROOT)/svm
svm_vm:
	mkdir -p svm_vm

svm_vm/unoctl: $(SVM_SRC)/guest/unoctl.c $(SVM_SRC)/guest/unoctl_all.c $(SVM_SRC)/guest/unoctl_fork.c $(SVM_SRC)/guest/unoctl_bench.c $(SVM_SRC)/guest/uno_ctl_uapi.h | svm_vm
	$(GUEST_CC) -static -O2 -Wall -Werror -I$(SVM_SRC)/guest -o $@ $<

svm_vm/uno_ctl.ko: $(SVM_KMOD) | svm_vm
	cp $< $@

# the Go client (b1/unoctl over /dev/uno-ctl's raw window): static, stdlib only, no network (GOPROXY=off)
SVM_GO_SRCS := $(M1_ROOT)/b1/go.mod $(wildcard $(M1_ROOT)/b1/unoctl/*.go $(M1_ROOT)/b1/cmd/uno-ctl-check/*.go)
svm_vm/uno-ctl-check: $(SVM_GO_SRCS) | svm_vm
	cd $(M1_ROOT)/b1 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod \
		go build -trimpath -ldflags='-s -w' -o $(BUILD_DIR)/$@ ./cmd/uno-ctl-check

# gap 3.2: node-agent's sel4 engine over /dev/uno-ctl (b1/cmd/uno-engine-check, docs/B1_DESIGN.md §3.4), run after the rest
SVM_ENGINE_SRCS := $(M1_ROOT)/b1/go.mod $(wildcard $(M1_ROOT)/b1/unoctl/*.go $(M1_ROOT)/b1/engine/*.go $(M1_ROOT)/b1/engine/sel4/*.go \
	$(M1_ROOT)/b1/engine/sel4/ringblk/*.go $(M1_ROOT)/b1/mmds/*.go $(M1_ROOT)/b1/cmd/uno-engine-check/*.go)
# gap 5.1 step 3: ENGINE_MUTANT=1 builds it with the mutant "Snapshot does not wait for a lazy restore's RAM"
# (b1/engine/sel4/mutant_lazy.go); the engine's stand must FAIL with it. The stamp rebuilds it when the flag changes
ENGINE_MUTANT ?= 0
engine-mutant.stamp: FORCE
	@echo $(ENGINE_MUTANT) | cmp -s - $@ || echo $(ENGINE_MUTANT) > $@
svm_vm/uno-engine-check: $(SVM_ENGINE_SRCS) engine-mutant.stamp | svm_vm
	cd $(M1_ROOT)/b1 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod \
		go build -trimpath $(if $(filter 1,$(ENGINE_MUTANT)),-tags lazymutant) -ldflags='-s -w' -o $(BUILD_DIR)/$@ ./cmd/uno-engine-check

# B1 step 5: the per-VM backend the engine starts (b1/cmd/uno-backend; it runs uno-ring-blk/uno-ring-net)
SVM_UBK_SRCS := $(M1_ROOT)/b1/go.mod $(wildcard $(M1_ROOT)/b1/mmds/*.go $(M1_ROOT)/b1/cmd/uno-backend/*.go)
svm_vm/uno-backend: $(SVM_UBK_SRCS) | svm_vm
	cd $(M1_ROOT)/b1 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod \
		go build -trimpath -ldflags='-s -w' -o $(BUILD_DIR)/$@ ./cmd/uno-backend

# R2/R3 of gap 2.3: the disk backend (manager/ring-blk, Rust on the crate uno-ring; io_uring): static, no dynamic section
SVM_BLK_SRCS := $(M1_SRC)/Cargo.toml $(M1_SRC)/Cargo.lock $(M1_SRC)/ring-blk/Cargo.toml $(wildcard $(M1_SRC)/ring-blk/src/*.rs) \
	$(M1_SRC)/ring/Cargo.toml $(wildcard $(M1_SRC)/ring/src/*.rs)
svm_vm/uno-ring-blk: $(SVM_BLK_SRCS) | svm_vm
	cd $(M1_SRC) && CARGO_TARGET_DIR=$(BUILD_DIR)/target-svm \
		RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static' \
		cargo build --locked --offline --profile svm-static -p uno-ring-blk --target x86_64-unknown-linux-gnu
	cp $(BUILD_DIR)/target-svm/x86_64-unknown-linux-gnu/svm-static/uno-ring-blk $@

# R4: the network backend of the same crate (a tap device per VM, bridged; and the stand's HTTP server)
svm_vm/uno-ring-net: $(SVM_BLK_SRCS) | svm_vm
	cd $(M1_SRC) && CARGO_TARGET_DIR=$(BUILD_DIR)/target-svm \
		RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static' \
		cargo build --locked --offline --profile svm-static -p uno-ring-blk --bin uno-ring-net --target x86_64-unknown-linux-gnu
	cp $(BUILD_DIR)/target-svm/x86_64-unknown-linux-gnu/svm-static/uno-ring-net $@

# R5: the snapshot backend of the same crate (a snapshot slot to a file and back)
svm_vm/uno-ring-snap: $(SVM_BLK_SRCS) | svm_vm
	cd $(M1_SRC) && CARGO_TARGET_DIR=$(BUILD_DIR)/target-svm \
		RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static' \
		cargo build --locked --offline --profile svm-static -p uno-ring-blk --bin uno-ring-snap --target x86_64-unknown-linux-gnu
	cp $(BUILD_DIR)/target-svm/x86_64-unknown-linux-gnu/svm-static/uno-ring-snap $@

# R3: how many create/IO/pause/resume/destroy cycles the service VM runs (svm_init reads /root/r3-cycles)
R3_CYCLES ?= 100
svm_vm/r3-cycles: FORCE | svm_vm
	@echo $(R3_CYCLES) | cmp -s - $@ || echo $(R3_CYCLES) > $@

# R5: how many SNAPSHOT/DESTROY/RESTORE cycles (svm_init reads /root/r5-cycles), and whether the RESTOREs are lazy
# (/root/r5-lazy: 1 = RESTORE{lazy}, 0 = without the flag, eager; the top-level Makefile passes M1S_LAZY, by default 1:
# since gap 5.1 step 3 every RESTORE{lazy} is lazy, docs/SNAP_CELL_51.md)
R5_CYCLES ?= 5
R5_LAZY ?= 0
svm_vm/r5-cycles: FORCE | svm_vm
	@echo $(R5_CYCLES) | cmp -s - $@ || echo $(R5_CYCLES) > $@
svm_vm/r5-lazy: FORCE | svm_vm
	@echo $(R5_LAZY) | cmp -s - $@ || echo $(R5_LAZY) > $@
# docs/X1_G1_HW.md day 3 (/root/r5-quiet, M1_QUIET_WAKE=1 = the top-level M1S_QUIET_WAKE=1): 1 = unoctl r5 holds the
# console lines of this VM (its own and its backends') from each RESTORE command to the restored guest's first echo
# reply and puts them out then (svm/guest/unoctl.c con_*); 0 = at once, as before
R5_QUIET := $(if $(filter 1,$(M1_QUIET_WAKE)),1,0)
svm_vm/r5-quiet: FORCE | svm_vm
	@echo $(R5_QUIET) | cmp -s - $@ || echo $(R5_QUIET) > $@

# uno-ctl 1.6 (docs/GUEST_TIME.md): when the image was built (Unix s; unoctl r5 checks the service VM's clock against
# it: the machine's, not the VMM's fake 2026-07-29). New every build, so the rootfs is packed every build
svm_vm/build-time: FORCE | svm_vm
	@date -u +%s > $@

# R3's parallel load cycle: how many requests its disk backend must have had at once (svm/guest/unoctl.c r3_par;
# gap 1.1: the top-level Makefile passes 1 for the VT-x stand, M1S_VTX=1, where each one is answered at once)
R3_PAR_MOST ?= 2
svm_vm/r3-par-most: FORCE | svm_vm
	@echo $(R3_PAR_MOST) | cmp -s - $@ || echo $(R3_PAR_MOST) > $@
# ... and how many times that cycle runs (HW_ACCEPT §9 row 20: 100 on a KVM stand or hardware; default 1)
R3_PAR_CYCLES ?= 1
svm_vm/r3-par-cycles: FORCE | svm_vm
	@echo $(R3_PAR_CYCLES) | cmp -s - $@ || echo $(R3_PAR_CYCLES) > $@

# CELLALL: 1 = IMAGE_VMM is the CELLALL VMM; svm_init then also runs its stand (unoctl all, docs/CELL_VMM_ALL.md)
svm_vm/cellall: FORCE | svm_vm
	@echo $(if $(CELLALL_LIBVMM),1,0) | cmp -s - $@ || echo $(if $(CELLALL_LIBVMM),1,0) > $@

# Gap 5.1 step 5 (docs/SNAP_CELL_51.md): FORK64=1 (the top-level M1S_FORK64=1) writes 1 into /root/svm-fork: svm_init then
# also runs FORK of a VM with a disk and a network under load, the child on a MAC of its own (unoctl fork). Default 0
FORK64 ?= 0
svm_vm/svm-fork: FORCE | svm_vm
	@echo $(FORK64) | cmp -s - $@ || echo $(FORK64) > $@

# Gap 2.1, first piece (docs/SVM_NODE.md): NODE=1 (the top-level M1S_NODE=1) lays the node bundle (SVM_NODE_DIR/root:
# mkfs.xfs, nft, GNU cp and their libraries; scripts/svm/node-bundle.sh) over the rootfs as a third cpio and
# writes 1 into /root/node: svm_init then runs svm/guest/svm_node at its end. NODE=0: no bundle, the script is in /root
# but not run (/root/node = 0)
NODE ?= 0
svm_vm/node: FORCE | svm_vm
	@echo $(NODE) | cmp -s - $@ || echo $(NODE) > $@

# the per-client bench (docs/BENCH_PER_CLIENT.md; the top-level M1S_BENCH): BENCH = "N CONC HOT SECS SETTLE QUIET SPIN_MS"
# into /root/bench and the agent's squashfs BENCH_SQSH as /root/agent.sqsh: svm_init then runs `unoctl bench` instead of
# R2..R5. BENCH=0: neither file is in the image
BENCH ?= 0
BENCH_SQSH ?=
svm_bench_home = $(if $(filter-out 0,$(BENCH)),svm_vm/bench svm_vm/agent.sqsh)
svm_vm/bench: FORCE | svm_vm
	@echo '$(BENCH)' | cmp -s - $@ || echo '$(BENCH)' > $@
svm_vm/agent.sqsh: $(BENCH_SQSH) | svm_vm
	cp $< $@

# gap 2.1 (docs/SVM_NODE.md §3): the service VM's base is libvmm's rootfs without its benchmark and ACPI tools (stress-ng,
# fio, ACPICA, the PCI/USB id databases): the image is loaded into the manager's chunks, each MB of it is the pool's
svm_vm/base.cpio.gz: $(INITRD) $(M1_ROOT)/scripts/svm/trim-rootfs.py | svm_vm
	$(PYTHON) -I $(M1_ROOT)/scripts/svm/trim-rootfs.py $(INITRD) $@

svm_vm/rootfs.cpio.gz: svm_vm/base.cpio.gz $(SVM_SRC)/guest/svm_init $(SVM_SRC)/guest/svm_node svm_vm/unoctl svm_vm/uno_ctl.ko svm_vm/uno-ctl-check svm_vm/uno-ring-blk \
		svm_vm/uno-ring-net svm_vm/uno-ring-snap svm_vm/r3-cycles svm_vm/r3-par-most svm_vm/r3-par-cycles svm_vm/r5-cycles svm_vm/r5-lazy svm_vm/r5-quiet svm_vm/cellall svm_vm/svm-fork svm_vm/uno-engine-check svm_vm/uno-backend svm_vm/build-time \
		svm_vm/node $(svm_bench_home) $(if $(filter 1,$(NODE)),$(SVM_NODE_DIR)/.ok) | svm_vm
	$(LIBVMM)/tools/packrootfs svm_vm/base.cpio.gz svm_vm/rootfs_staging -o $@ --startup $(SVM_SRC)/guest/svm_init \
		--home svm_vm/unoctl svm_vm/uno_ctl.ko svm_vm/uno-ctl-check svm_vm/uno-ring-blk svm_vm/uno-ring-net \
		svm_vm/uno-ring-snap svm_vm/r3-cycles svm_vm/r3-par-most svm_vm/r3-par-cycles svm_vm/r5-cycles svm_vm/r5-lazy svm_vm/r5-quiet svm_vm/cellall svm_vm/svm-fork svm_vm/uno-engine-check svm_vm/uno-backend svm_vm/build-time \
		$(SVM_SRC)/guest/svm_node svm_vm/node $(svm_bench_home)
ifeq ($(NODE),1)
	{ gunzip -dc $@ && cd $(SVM_NODE_DIR)/root && find . | LC_ALL=C sort | cpio --quiet -o -H newc -R 0:0; } | gzip > $@.node && mv -f $@.node $@
endif

svm_vm/dsdt.aml: $(SVM_SRC)/svm_dsdt.dsl $(SVM_SRC)/uctl_dev.h | svm_vm
	$(IASL) -I$(SVM_SRC) -p $@ $< >/dev/null

svm_images.o: $(M1_SYS)/cell_guest_images.S $(SVM_LINUX) svm_vm/dsdt.aml svm_vm/rootfs.cpio.gz
	$(CC) -c -x assembler-with-cpp -target $(TARGET) -DGUEST_KERNEL_IMAGE_PATH=\"$(SVM_LINUX)\" \
		-DGUEST_DSDT_AML_PATH=\"svm_vm/dsdt.aml\" -DGUEST_INITRD_IMAGE_PATH=\"svm_vm/rootfs.cpio.gz\" $< -o $@

svm_vmm.o: $(SVM_SRC)/svm_vmm.c $(SVM_SRC)/uctl_dev.h $(M1_SYS)/cell.h vmm_cflags.stamp
	$(CC) $(CFLAGS) $(if $(filter 1,$(M1_V13)),-DSVM_RING_RETRY) $(SVM_HW_CFLAGS) -I$(SVM_SRC) -I$(M1_SYS) -c -o $@ $<

svm_vmm.elf: svm_vmm.o svm_images.o libvmm.a libsddf_util_debug.a $(M1_SYS)/cell.ld $(M1_ROOT)/scripts/m1/patch-cell.py
	$(LD) -L$(BOARD_DIR)/lib -T$(M1_SYS)/cell.ld svm_vmm.o svm_images.o \
		--start-group libvmm.a libsddf_util_debug.a -lmicrokit --end-group -o $@
	$(PYTHON) -I $(M1_ROOT)/scripts/m1/patch-cell.py $@ --name svm_vmm --pps 0x3

.PRECIOUS: svm_vm svm_vm/rootfs.cpio.gz
endif

# ---- the manager: Rust static library (cargo) + libmicrokit
$(MGR_LIB): FORCE
	cd $(M1_SRC)/sel4 && $(CARGO_M1) -p uno-mgr $(if $(M1_MGR_FEATURES),--features $(M1_MGR_FEATURES))

# The test controller: its own cargo invocation (it enables uno-ctl's testkit feature, which
# must not reach the manager's build), after the manager's so the two do not fight over the
# target directory.
$(CTL_LIB): $(MGR_LIB) FORCE
	cd $(M1_SRC)/sel4 && $(CARGO_M1) -p uno-ctl-test

# Gap 1.1 on hardware (M1_HW=1: make m1-hw, docs/M1_HW.md): the controller also shows its verdict lines on
# the test server's framebuffer and resets the machine M1_HW_AUTORESET_S seconds after its script
# (manager/sys/ctl_hw.c, fb/fbcon.c). The Rust controller is unchanged: the linker sends its
# microkit_dbg_putc and libmicrokit's call of its init through ctl_hw.c (--wrap). meta.py maps the
# framebuffer and gives the reset ports (--hw-fb, --hw-reset in M1_META_ARGS).
ifeq ($(M1_HW),1)
FB_SRC := $(M1_ROOT)/fb
M1_HW_AUTORESET_S ?= 0
# the framebuffer window (meta.py --hw-fb dynamic, docs/USB_BOOT.md §2): its size, its 2 MiB frames and the page with the
# bootinfo's framebuffer chunk (hw_fbinfo); M1HW_FB_DYNAMIC: the PD takes the geometry from that page
M1_FB_CFLAGS := -DM1HW_FBINFO_VADDR=0x36000000ul -DM1HW_FB_WINDOW=0x1000000ul -DM1HW_FB_FRAME=0x200000ul \
	$(if $(findstring --hw-fb dynamic,$(M1_META_ARGS)),-DM1HW_FB_DYNAMIC)
M1_HW_CFLAGS := -DM1HW_FB_VADDR=0x40000000ul $(M1_FB_CFLAGS) -DM1HW_AUTORESET_S=$(M1_HW_AUTORESET_S) '-DM1HW_STAND="M1 stand $(M1_HW_TESTS)"'
CTL_HW_OBJS := ctl_hw.o ctl_fbcon.o
CTL_HW_LDFLAGS := --wrap=microkit_dbg_putc --wrap=init

hw_cflags.stamp: FORCE
	@echo '$(M1_HW_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(M1_HW_CFLAGS)' > $@

ctl_hw.o: $(M1_SYS)/ctl_hw.c $(FB_SRC)/fbcon.h hw_cflags.stamp
	$(CC) $(CFLAGS) -I$(FB_SRC) $(M1_HW_CFLAGS) -c -o $@ $<

ctl_fbcon.o: $(FB_SRC)/fbcon.c $(FB_SRC)/fbcon.h $(FB_SRC)/font8x16.h
	$(CC) $(CFLAGS) -I$(FB_SRC) -c -o $@ $<

# Stand 64 (M1_SVM=1) has no controller: the manager draws the service VM's verdict (manager/sys/mgr_hw.c, linked
# around the manager's prints with --wrap=microkit_dbg_putc), the service VM's VMM hands it the guest's verdict
# lines (-DSVM_HW_SCREEN), and the manager's cargo feature hw-screen lets that cell send console lines.
ifeq ($(M1_SVM),1)
# RESULT lines the screen waits for: svm and engine, plus cellall, fork and svm-node when the image runs them (20.11: a
# FORK64 image ended its verdict after engine and reset the machine before the FORK ran)
# (the bench image, BENCH != 0: svm_init runs the bench instead of R2..R5 and the engine: its RESULT bench only)
M1HW_N_RESULTS := $(if $(filter-out 0,$(BENCH)),1,$(words svm engine $(if $(CELLALL_LIBVMM),cellall) $(if $(filter 1,$(FORK64)),fork) $(if $(filter 1,$(NODE)),svm-node)))
MGR_HW_CFLAGS := -DM1HW_FB_VADDR=0x38000000ul $(M1_FB_CFLAGS) -DM1HW_AUTORESET_S=$(M1_HW_AUTORESET_S) -DM1HW_RESULTS=$(M1HW_N_RESULTS) \
	$(if $(M1_HW_AUTORESET_FAIL_S),-DM1HW_AUTORESET_FAIL_S=$(M1_HW_AUTORESET_FAIL_S)) \
	'-DM1HW_STAND="M1 stand $(M1_HW_TESTS)"'
MGR_HW_OBJS := mgr_hw.o ctl_fbcon.o
MGR_HW_LDFLAGS := --wrap=microkit_dbg_putc
SVM_HW_CFLAGS := -DSVM_HW_SCREEN
comma := ,
M1_MGR_FEATURES := $(if $(M1_MGR_FEATURES),$(M1_MGR_FEATURES)$(comma))hw-screen

mgr_hw_cflags.stamp: FORCE
	@echo '$(MGR_HW_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(MGR_HW_CFLAGS)' > $@

mgr_hw.o: $(M1_SYS)/mgr_hw.c $(FB_SRC)/fbcon.h mgr_hw_cflags.stamp
	$(CC) $(CFLAGS) -I$(FB_SRC) $(MGR_HW_CFLAGS) -c -o $@ $<
endif

# The installer without the controller (M1_INSTALL=1, no M1_CTL, docs/INSTALLER_KEYBOARD.md): the manager draws the
# installer's screen from its MGR|SCREEN lines (manager/sys/inst_hw.c, --wrap=microkit_dbg_putc as on stand 64). No
# reset: the last screen stays until the person removes the stick.
ifeq ($(M1_INSTALL)-$(M1_CTL)-$(M1_SVM),1--)
MGR_HW_CFLAGS := -DM1HW_FB_VADDR=0x38000000ul $(M1_FB_CFLAGS)
MGR_HW_OBJS := inst_hw.o ctl_fbcon.o
MGR_HW_LDFLAGS := --wrap=microkit_dbg_putc

mgr_hw_cflags.stamp: FORCE
	@echo '$(MGR_HW_CFLAGS)' | cmp -s - $@ 2>/dev/null || echo '$(MGR_HW_CFLAGS)' > $@

inst_hw.o: $(M1_SYS)/inst_hw.c $(FB_SRC)/fbcon.h mgr_hw_cflags.stamp
	$(CC) $(CFLAGS) -I$(FB_SRC) $(MGR_HW_CFLAGS) -c -o $@ $<
endif
endif

controller.elf: $(CTL_LIB) $(CTL_HW_OBJS)
	$(LD) $(LDFLAGS) $(CTL_HW_LDFLAGS) $(CTL_HW_OBJS) $(CTL_LIB) --start-group -lmicrokit -Tmicrokit.ld --end-group -o $@

vm_manager.elf: $(MGR_LIB) cell_images.o $(MGR_PAYLOAD_OBJ) $(MGR_HW_OBJS)
	$(LD) $(LDFLAGS) $(MGR_HW_LDFLAGS) $(MGR_HW_OBJS) $(MGR_LIB) cell_images.o $(MGR_PAYLOAD_OBJ) --start-group -lmicrokit -Tmicrokit.ld --end-group -o $@

$(SYSTEM_FILE): $(M1_SYS)/meta.py $(IMAGES)
	PYTHONPATH=${SDDF}/tools/meta:$$PYTHONPATH $(PYTHON) $(M1_SYS)/meta.py --sddf $(SDDF) --board $(MICROKIT_BOARD) \
		--output . --sdf $(SYSTEM_FILE) $(M1_META_ARGS)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(if $(M1_NVME),$(OBJCOPY) --update-section .device_resources=blk_driver_device_resources.data \
		--update-section .blk_driver_config=blk_driver.data --update-section .timer_client_config=timer_client_blk_driver.data blk_driver.elf)
	$(if $(M1_USBNET),$(OBJCOPY) --update-section .usb_driver_config=usb_driver.data --update-section .usbnet_config=usbnet_config.data \
		--update-section .timer_client_config=timer_client_usb.data usbnet_driver.elf)
	$(if $(M1_KEYS),$(OBJCOPY) --update-section .keys_config=keys_config.data keys.elf)
	$(if $(and $(M1_KEYS),$(M1_USBNET)),$(OBJCOPY) --update-section .kbd_config=kbd_config_usb.data usbnet_driver.elf)
	$(if $(and $(M1_FILES),$(M1_USBNET)),$(OBJCOPY) --update-section .usb_files_config=usb_files_config.data usbnet_driver.elf)
	$(if $(M1_KBD),$(OBJCOPY) --update-section .usb_driver_config=usb_driver_kbd.data --update-section .kbd_config=kbd_config.data \
		--update-section .timer_client_config=timer_client_kbd.data kbd_pd.elf)
	$(if $(M1_NIC),$(OBJCOPY) --update-section .net_driver_config=net_driver.data \
		--update-section .netmux_config=netmux_config.data netmux.elf && \
		$(OBJCOPY) --update-section .net_driver_config=usb_port_net.data \
		--update-section .netport_config=usb_netport.data usbnet_driver.elf && \
		$(OBJCOPY) --update-section .net_driver_config=nic_port_net.data --update-section .nic_config=nic_config.data \
		--update-section .timer_client_config=timer_client_nic.data nic_pd.elf)
	$(if $(M1_BROKER),$(if $(M1_NIC),,$(OBJCOPY) --update-section .net_driver_config=net_driver.data usbnet_driver.elf &&) \
		$(OBJCOPY) --update-section .net_virt_rx_config=net_virt_rx.data network_virt_rx.elf && \
		$(OBJCOPY) --update-section .net_virt_tx_config=net_virt_tx.data network_virt_tx.elf && \
		$(OBJCOPY) --update-section .net_copy_config=net_copy_broker_net_copier.data network_copy.elf && \
		$(OBJCOPY) --update-section .device_resources=serial_driver_device_resources.data \
			--update-section .serial_driver_config=serial_driver_config.data serial_driver.elf && \
		$(OBJCOPY) --update-section .serial_virt_tx_config=serial_virt_tx.data serial_virt_tx.elf && \
		$(OBJCOPY) --update-section .timer_client_config=timer_client_broker.data \
			--update-section .net_client_config=net_client_broker.data \
			--update-section .serial_client_config=serial_client_broker.data \
			--update-section .lib_sddf_lwip_config=lib_sddf_lwip_config_broker.data broker.elf)
	$(PYTHON) $(M1_ROOT)/scripts/m1/check-consts.py $(M1_SYS)/cell.h $(M1_SRC)/sel4/mgr/src
	$(PYTHON) $(M1_ROOT)/scripts/m1/check-consts.py $(M1_ROOT)/svm/uctl_dev.h $(M1_SRC)/sel4/mgr/src
	$(PYTHON) $(M1_ROOT)/scripts/m1/check-consts.py --strip UNO_RING_ $(M1_SRC)/ring/uno_ring.h $(M1_SRC)/ring/src
	$(PYTHON) $(M1_ROOT)/scripts/m1/check-consts.py $(M1_ROOT)/usb/kbd_ring.h $(M1_SRC)/sel4/mgr/src
	$(PYTHON) $(M1_ROOT)/scripts/m1/check-seams.py vm_manager.elf .mgr_config mgr_config.data --symbol uno_cell_images 96 \
		$(if $(filter 1,$(M1_INSTALL) $(M1_AB)),--symbol uno_install_payload 32)
	$(OBJCOPY) --update-section .mgr_config=mgr_config.data vm_manager.elf
	$(if $(M1_CTL),$(PYTHON) $(M1_ROOT)/scripts/m1/check-seams.py controller.elf .ctl_config ctl_config.data)
	$(if $(M1_CTL),$(OBJCOPY) --update-section .ctl_config=ctl_config.data controller.elf)

# Hardware builds: m1.system is remade when meta.py's arguments change (M1HW_FB_PADDR, pc 0xfa000000 or q35
# 0x80000000, shares build/m1v/sys-debug-hw*; without this a pc build after a q35 one kept the q35 address).
ifeq ($(M1_HW),1)
m1_meta_args.stamp: FORCE
	@echo '$(M1_META_ARGS)' | cmp -s - $@ 2>/dev/null || echo '$(M1_META_ARGS)' > $@
$(SYSTEM_FILE): m1_meta_args.stamp
endif

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) \
		--config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

# ---- header dependencies of the objects built here (cell_*.o, svm_vmm.o). The toolchain's -MD writes a .d
# next to every object; libvmm's vmm.mk and sDDF's util.mk read theirs, this file did not, so these objects
# were rebuilt only when a file named in their rule changed. A libvmm patch that changes a structure then
# left them with the old layout next to a libvmm.a with the new one: with v13/patches/libvmm/0008 (struct
# virtio_blk_device grew by 1 KiB) libvmm's virtio-blk init wrote past cell_disk.c's `disk`, over the VMM's
# port handlers - the guest lost its RTC and PCI (10.11.2026). -MP: a header that goes away does not stop
# the build.
CFLAGS += -MP
-include $(wildcard *.d)

FORCE:
.PHONY: all FORCE
