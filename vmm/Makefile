# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm — virtual machines on seL4 (Microkit + libvmm).
#
# V0: Linux guest in a VMM protection domain on seL4, aarch64, QEMU TCG (virt, virtualization=on).
#   make deps          fetch pinned libvmm/sDDF/guest images/sdfgen into vendor/ (see deps.lock)
#   make v0            build out/v0/loader.img (virtio-net + virtio-blk + virtio-console via sDDF)
#   make v0-run        boot it, log in, ping + HTTP to the host, write/remount/read the disk,
#                      check the bytes on the host side; PASS/FAIL + timings
#   make v0-simple     build out/v0/loader-simple.img (libvmm "simple": UART passthrough, no virtio)
#   make v0-run-simple boot it to a shell
#   make v0-shell      interactive console of the virtio image (Ctrl-A x to quit QEMU)
#   CONFIG=release     same targets with the release seL4 kernel (no kernel/VMM debug prints)
#   make clean         remove build/ (keeps out/ and vendor/)
#
# All timings are QEMU TCG emulation on a development machine, not hardware.

ROOT          := $(abspath .)
# Host selection by uname: Linux (the build/test stand on the server, docs/LINUX_HOST.md) takes its
# tool paths from scripts/linux/host.mk; other hosts get the same in-tree defaults below.
ifeq ($(shell uname -s),Linux)
include $(ROOT)/scripts/linux/host.mk
endif
# Spark's kernel patches as the SDK scripts read them (the vendor/spark mirror that make deps builds from
# scripts/linux/spark-patches; SPARK= points elsewhere):
# every kernel below depends on them, so a refreshed mirror rebuilds the SDKs (28.10: a stale mirror built the
# manager kernel without sel4-0006…0009 and make saw nothing — SHA256SUMS alone was older than the SDK).
SPARK_KPATCHES := $(wildcard $(or $(SPARK),$(ROOT)/vendor/spark)/cells/patches/sel4-*.patch)
MICROKIT_SDK  ?= $(ROOT)/vendor/microkit/microkit-sdk-2.3.1
BOARD         := qemu_virt_aarch64
CONFIG        ?= debug
JOBS          ?= 4
RUN_TIMEOUT   ?= 240

LIBVMM        := $(ROOT)/vendor/libvmm
SDDF          := $(LIBVMM)/dep/sddf
PYTHON_VENV   := $(ROOT)/vendor/venv/bin/python
GUEST         := $(ROOT)/vendor/guest-images/aarch64
LINUX         := $(GUEST)/8b1d3a8587c60428c79d3e1981e7b6a7c653e1f8-linux/Image
INITRD        := $(GUEST)/e800d52939b73281670df8598cb9c616dfd44f10-rootfs.cpio.gz/rootfs.cpio.gz

BUILD         := $(ROOT)/build
# used by immediately expanded variables in several blocks (USB_QEMU_DEV, M1S_STEPS): must come first
comma        := ,
empty        :=
space        := $(empty) $(empty)
OUT           := $(ROOT)/out/v0
export PATH   := $(ROOT)/tools:$(PATH)

SFX           := $(if $(filter debug,$(CONFIG)),,-$(CONFIG))
V0_IMG        := $(OUT)/loader$(SFX).img
V0_SIMPLE_IMG := $(OUT)/loader-simple$(SFX).img
DISK          := $(OUT)/blk_storage
DISK_SIZE     := 16777216

# QEMU devices for the virtio image: same as libvmm's `make qemu` for virtio_mmio
QEMU_VIRTIO := --machine virt,virtualization=on,secure=off -- \
	-global virtio-mmio.force-legacy=false \
	-drive file=$(DISK),format=raw,if=none,id=hd \
	-device virtio-blk-device,drive=hd,bus=virtio-mmio-bus.1 \
	-device virtio-net-device,netdev=netdev0,bus=virtio-mmio-bus.0 \
	-netdev user,id=netdev0

LIBVMM_MAKE_ARGS := MICROKIT_SDK=$(MICROKIT_SDK) MICROKIT_BOARD=$(BOARD) MICROKIT_CONFIG=$(CONFIG) \
	LINUX=$(LINUX) INITRD=$(INITRD)

.PHONY: all deps v0 v0-simple v0-run v0-run-simple v0-shell clean distclean

all: v0

deps:
	scripts/fetch-deps.sh

$(LINUX) $(INITRD) $(PYTHON_VENV):
	scripts/fetch-deps.sh

# --- V0 main image: libvmm examples/virtio_mmio, unchanged sources, two build-time tweaks:
#  * guest net init without the NTP call to pool.ntp.org (test must not need the Internet)
#  * a DT overlay with rng-seed/kaslr-seed, generated fresh for every build, so the guest's CRNG
#    is ready at boot instead of after ~12 s of jitter-entropy (the "simple" example ships a
#    fixed seed in its DTS). Per-boot seeding belongs in the VMM — see docs/V0_REPORT.md.
# CHECK_FLAGS_BOARD_MD5 is given its own name: the example's flag stamp and sDDF's share the prefix
# .board_cflags- and each rule deletes the other's, so under -j the build fails at random with
# "file not found: .board_cflags-…" (seen on every other run on the 20-thread server).
v0: $(V0_IMG)

# libvmm for the aarch64 spikes: the pinned copy plus the virtio hardening of v13 (scripts/v0/prepare-libvmm.sh)
V0_LIBVMM := $(BUILD)/v0/libvmm

$(V0_LIBVMM)/.patched: $(wildcard v13/patches/libvmm/000[267]-*.patch v13/patches/libvmm/001[45]-*.patch) scripts/v0/prepare-libvmm.sh
	scripts/v0/prepare-libvmm.sh $(V0_LIBVMM)

$(V0_IMG): $(LINUX) $(INITRD) $(PYTHON_VENV) $(V0_LIBVMM)/.patched v0/guest/net_client_init FORCE
	@mkdir -p $(BUILD)/v0$(SFX) $(OUT)
	scripts/gen-rng-seed-overlay.sh $(BUILD)/v0$(SFX)/rng_seed_overlay.dts
	$(MAKE) -C $(V0_LIBVMM)/examples/virtio_mmio -j$(JOBS) BUILD_DIR=$(BUILD)/v0$(SFX) $(LIBVMM_MAKE_ARGS) \
		PYTHON=$(PYTHON_VENV) CHECK_FLAGS_BOARD_MD5=.uno_v0_cflags \
		"CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"GIC_DT_OVERLAY=gic_v2_overlay.dts $(BUILD)/v0$(SFX)/rng_seed_overlay.dts"
	cp $(BUILD)/v0$(SFX)/loader.img $@
	cp $(BUILD)/v0$(SFX)/report.txt $(OUT)/report$(SFX).txt
	@ls -la $@

v0-simple: $(V0_SIMPLE_IMG)

$(V0_SIMPLE_IMG): $(LINUX) $(INITRD) FORCE
	@mkdir -p $(BUILD)/simple$(SFX) $(OUT)
	$(MAKE) -C $(LIBVMM)/examples/simple -j$(JOBS) BUILD_DIR=$(BUILD)/simple$(SFX) $(LIBVMM_MAKE_ARGS)
	cp $(BUILD)/simple$(SFX)/loader.img $@
	@ls -la $@

# fresh 16 MiB disk: GPT, one FAT partition at 1 MiB (sDDF's mkvirtdisk), every run
$(DISK): FORCE
	@mkdir -p $(OUT)
	@rm -f $@
	$(SDDF)/tools/mkvirtdisk $@ 1 512 $(DISK_SIZE) GPT >/dev/null

v0-run: $(DISK)
	@test -f $(V0_IMG) || { echo "no $(V0_IMG): run 'make v0' first"; exit 1; }
	python3 -I scripts/qemu_run.py --img $(V0_IMG) --steps scripts/steps/virtio$(SFX).json \
		--timeout $(RUN_TIMEOUT) --http --log $(OUT)/run-virtio$(SFX).log --result $(OUT)/run-virtio$(SFX).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(DISK)@@1M ::/v0.txt | grep -q "UNO_V0_DISK_2_$$TOKEN"' \
		$(QEMU_VIRTIO)

v0-run-simple:
	@test -f $(V0_SIMPLE_IMG) || { echo "no $(V0_SIMPLE_IMG): run 'make v0-simple' first"; exit 1; }
	python3 -I scripts/qemu_run.py --img $(V0_SIMPLE_IMG) --steps scripts/steps/simple$(SFX).json \
		--timeout $(RUN_TIMEOUT) --log $(OUT)/run-simple$(SFX).log --result $(OUT)/run-simple$(SFX).json

v0-shell: $(DISK)
	qemu-system-aarch64 -machine virt,virtualization=on,secure=off -accel tcg -cpu cortex-a53 \
		-m size=2G -nographic -serial mon:stdio \
		-device loader,file=$(V0_IMG),addr=0x70000000,cpu-num=0 \
		$(wordlist 4,100,$(QEMU_VIRTIO))

# --- V2 snapshot spike: memory snapshot + restore of a running guest (docs/V2_SNAPSHOT_SPIKE.md) ---
#   make v2-kernel     our seL4 (kernel-patches/snapshot) + SDK around it -> build/v2/sdk, with the
#                      Microkit tool of v2/microkit-patches (VMM owns the stage-2 mapping of guest RAM)
#   make v2-snap       out/v2/loader-snap.img: the V0 system with a snapshot-capable VMM
#   make v2-snap-run   boot, start a counter, snapshot -> destroy -> restore in place (eager and
#                      lazy), then hibernate to a file and restore it in a NEW QEMU instance; checks
#                      shell, counter, ping, new HTTP connection, disk; PASS/FAIL + timings
# QEMU gets Arm semihosting (the VMM writes/reads the snapshot file on the host through it).
V2_SDK        := $(BUILD)/v2/sdk
V2_BUILD      := $(BUILD)/v2/snap$(SFX)
V2_OUT        := $(ROOT)/out/v2
V2_IMG        := $(V2_OUT)/loader-snap$(SFX).img
V2_KERNEL     := $(V2_SDK)/board/$(BOARD)/$(CONFIG)/elf/sel4.elf
V2_DISK       := $(V2_OUT)/blk_storage
V2_SRCS       := $(wildcard v2/snap/*.c v2/snap/*.h v2/snap/*.py v2/snap/*.mk v2/guest/*.S)

.PHONY: v2-kernel v2-snap v2-snap-run v2-snap-shell

v2-kernel: $(V2_KERNEL)

$(V2_KERNEL): $(wildcard kernel-patches/snapshot/*.patch) $(wildcard v2/microkit-patches/*.patch) \
		scripts/v2/make-kernel.sh scripts/v2/make-microkit.sh
	JOBS=$(JOBS) scripts/v2/make-kernel.sh
	scripts/v2/make-microkit.sh

v2-snap: $(V2_IMG)

$(V2_IMG): $(V2_KERNEL) $(LINUX) $(INITRD) $(PYTHON_VENV) $(V2_SRCS) $(V0_LIBVMM)/.patched v0/guest/net_client_init FORCE
	@mkdir -p $(V2_BUILD) $(V2_OUT)
	scripts/gen-rng-seed-overlay.sh $(V2_BUILD)/rng_seed_overlay.dts
	$(MAKE) -C $(V2_BUILD) -f $(ROOT)/v2/snap/snap.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(V2_SDK) MICROKIT_BOARD=$(BOARD) MICROKIT_CONFIG=$(CONFIG) BUILD_DIR=$(V2_BUILD) \
		LIBVMM=$(V0_LIBVMM) SDDF=$(V0_LIBVMM)/dep/sddf VIRTIO_EXAMPLE=$(V0_LIBVMM)/examples/virtio_mmio V2_SRC=$(ROOT)/v2/snap \
		LINUX=$(LINUX) INITRD=$(INITRD) PYTHON=$(PYTHON_VENV) CC_USERLEVEL=clang MICROKIT_TOOL=$(V2_SDK)/bin/microkit \
		BLK_NUM_PART=1 BLK_SIZE=512 BLK_MEM=$(DISK_SIZE) \
		"CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"GIC_DT_OVERLAY=gic_v2_overlay.dts $(V2_BUILD)/rng_seed_overlay.dts"
	cp $(V2_BUILD)/loader.img $@
	cp $(V2_BUILD)/report.txt $(V2_OUT)/report-snap$(SFX).txt
	@ls -la $@

v2-snap-run:
	@test -f $(V2_IMG) || { echo "no $(V2_IMG): run 'make v2-snap' first"; exit 1; }
	@mkdir -p $(V2_OUT)
	@test "$(CONFIG)" = debug || { echo "v2-snap-run: debug only (the VMM reports through the seL4 debug console)"; exit 1; }
	python3 -I scripts/v2/snap_run.py --img $(V2_IMG) --out $(V2_OUT) --sddf $(SDDF) --disk-size $(DISK_SIZE) \
		--timeout $(RUN_TIMEOUT)

v2-snap-shell:
	@test -f $(V2_IMG) || { echo "no $(V2_IMG): run 'make v2-snap' first"; exit 1; }
	@mkdir -p $(V2_OUT)
	@test -f $(V2_DISK) || $(SDDF)/tools/mkvirtdisk $(V2_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	cd $(V2_OUT) && qemu-system-aarch64 -machine virt,virtualization=on,secure=off -accel tcg -cpu cortex-a53 \
		-m size=2G -nographic -serial mon:stdio \
		-semihosting-config enable=on,target=native,userspace=on,arg=uno-vmm,arg=snapfile=$(V2_OUT)/shell-snap.bin \
		-device loader,file=$(V2_IMG),addr=0x70000000,cpu-num=0 \
		-global virtio-mmio.force-legacy=false -drive file=$(V2_DISK),format=raw,if=none,id=hd \
		-device virtio-blk-device,drive=hd,bus=virtio-mmio-bus.1 \
		-device virtio-net-device,netdev=netdev0,bus=virtio-mmio-bus.0 -netdev user,id=netdev0

clean:
	rm -rf $(BUILD)

distclean: clean
	rm -rf $(ROOT)/out

FORCE:

# ---- AMD SVM spike (docs/AMD_SVM_DESIGN.md, docs/AMD_SVM_SPIKE.md) ---------------------------
# seL4 16.0.0 + Spark's kernel patches (../spark/cells/patches) + kernel-patches/svm, x86_64 pc99, QEMU TCG
# -cpu EPYC,+svm,+npt. Needs x86_64-elf-gcc (brew), cmake, python3.14.
#   make svm-spike         prepare the kernel source, build kernel + test root task -> build/svm/
#   make svm-spike-run     boot it, run the tests, PASS/FAIL (log in build/svm/run-<config>.log)
#   SVM_CONFIG=release     same with the release kernel (no debug prints; test writes COM1 itself)
#   SVM_NODES=2            multi-core kernel (KernelMaxNumNodes), QEMU -smp 2: adds the SMP unmap check
#   make svm-mutants       self-check of the [TLB]/SMP/deadline checks: kernels with one deliberate defect must FAIL
#   make svm-clean         remove build/svm (keeps vendor/)
#   SVM_DEADLINE=0         spike kernel without KernelX86SVMDeadline (kernel-patches/svm/0012; default 1:
#                          with it, and the deadline tests run; docs/SVM_DEADLINE_DESIGN.md)
#   make svm-deadline-identical  kernels without the option (SVM, Spark, X1/G1 VMX) are byte for byte
#                          the same with and without svm/0012
#   make svm-deadline-measure  kernel entries per guest timer tick in V5a, sDDF timer driver vs VMEnter
#                          deadline (debug kernels with tests/svm/count-entries.patch; emulator figures)
SVM_BUILD    := $(BUILD)/svm
SVM_CONFIG   ?= debug
SVM_NODES    ?= 1
SVM_DEADLINE ?= 1
SVM_VAR      := $(SVM_CONFIG)$(if $(filter-out 1,$(SVM_NODES)),-smp$(SVM_NODES))$(if $(filter 0,$(SVM_DEADLINE)),-nodl)
SVM_KDIR     := $(SVM_BUILD)/kernel-$(SVM_VAR)
SVM_IMG      := $(SVM_BUILD)/svmtest-$(SVM_VAR).elf
SVM_KOPTS    := -DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON \
                $(if $(filter-out 1,$(SVM_NODES)),-DKernelMaxNumNodes=$(SVM_NODES) -DKernelNumDomains=1)
SVM_SPIKE_KOPTS := $(SVM_KOPTS) $(if $(filter 1,$(SVM_DEADLINE)),-DKernelX86SVMDeadline=ON)
SVM_QEMU_SMP := $(if $(filter-out 1,$(SVM_NODES)),-smp $(SVM_NODES))
SVM_TIMEOUT  ?= 180

.PHONY: svm-spike svm-spike-run svm-mutants svm-clean svm-deadline-identical svm-deadline-measure

svm-spike:
	scripts/svm/prepare-src.sh $(SVM_BUILD)/src/seL4
	JOBS=$(JOBS) scripts/svm/build-kernel.sh $(SVM_BUILD)/src/seL4 $(SVM_KDIR) $(SVM_CONFIG) $(SVM_SPIKE_KOPTS)
	scripts/svm/build-test.sh $(SVM_KDIR) $(SVM_IMG)
	rm -rf $(SVM_KDIR)/build $(SVM_BUILD)/obj

svm-spike-run:
	@test -f $(SVM_IMG) || { echo "no $(SVM_IMG): run 'make svm-spike' first"; exit 1; }
	python3 -I tests/svm/run.py $(SVM_KDIR)/sel4_32.elf $(SVM_IMG) $(SVM_BUILD)/run-$(SVM_VAR).log $(SVM_TIMEOUT) $(SVM_QEMU_SMP)

svm-mutants:
	JOBS=$(JOBS) scripts/svm/mutants.sh $(SVM_BUILD)/mutants

svm-deadline-identical:
	JOBS=$(JOBS) scripts/svm/check-deadline-identical.sh $(SVM_BUILD)/deadline-identical

svm-deadline-measure:
	JOBS=$(JOBS) scripts/svm/deadline-measure.sh $(BUILD)/dlm

svm-clean:
	rm -rf $(SVM_BUILD)

# ---- AMD-Vi spike (docs/AMD_VI_DESIGN.md) ---------------------------------------------------
# The SVM spike kernel + kernel-patches/amdvi with KernelAMDVi=ON, and a root task that drives two
# emulated DMA devices behind QEMU's AMD IOMMU (-machine q35 -device amd-iommu -device edu x2, TCG).
#   make amdvi-spike       prepare the kernel source, build kernel + test root task -> build/amdvi/
#   make amdvi-spike-run   boot it, run the tests, PASS/FAIL (log in build/amdvi/run-<config>.log)
#   AMDVI_CONFIG=release   same with the release kernel
#   make amdvi-identical   build the kernels of the other configurations with and without the amdvi
#                          patches and compare them byte for byte
#   make amdvi-mutants     self-check of the test: kernels with one deliberate defect each must FAIL
#   make amdvi-clean       remove build/amdvi
AMDVI_BUILD   := $(BUILD)/amdvi
AMDVI_CONFIG  ?= debug
AMDVI_KDIR    := $(AMDVI_BUILD)/kernel-$(AMDVI_CONFIG)
AMDVI_IMG     := $(AMDVI_BUILD)/amdvitest-$(AMDVI_CONFIG).elf
AMDVI_KOPTS   := $(SVM_KOPTS) -DKernelAMDVi=ON
AMDVI_TIMEOUT ?= 180

.PHONY: amdvi-spike amdvi-spike-run amdvi-identical amdvi-mutants amdvi-clean

amdvi-spike:
	scripts/amdvi/prepare-src.sh $(AMDVI_BUILD)/src/seL4
	JOBS=$(JOBS) scripts/svm/build-kernel.sh $(AMDVI_BUILD)/src/seL4 $(AMDVI_KDIR) $(AMDVI_CONFIG) $(AMDVI_KOPTS)
	scripts/amdvi/build-test.sh $(AMDVI_KDIR) $(AMDVI_IMG)
	rm -rf $(AMDVI_KDIR)/build $(AMDVI_BUILD)/obj

amdvi-spike-run:
	@test -f $(AMDVI_IMG) || { echo "no $(AMDVI_IMG): run 'make amdvi-spike' first"; exit 1; }
	python3 -I tests/amdvi/run.py $(AMDVI_KDIR)/sel4_32.elf $(AMDVI_IMG) $(AMDVI_BUILD)/run-$(AMDVI_CONFIG).log $(AMDVI_TIMEOUT)

amdvi-identical:
	JOBS=$(JOBS) scripts/amdvi/check-identical.sh $(AMDVI_BUILD)/identical

amdvi-mutants:
	JOBS=$(JOBS) scripts/amdvi/mutants.sh $(AMDVI_BUILD)/mutants

amdvi-clean:
	rm -rf $(AMDVI_BUILD)

# ---- E2: VT-d interrupt remapping (docs/E2_VTD_IR_REPORT.md) --------------------------------
# kernel-patches/vtx/0015 (KernelVTDIntRemap, default off) and a root task that plays hostile driver
# for two edu devices and an NVMe controller behind QEMU's Intel IOMMU (intremap=on).
#   make vtd-qemu          QEMU 11.1.2 + tests/vtd/qemu-vtd-test.patch (CFI, requester IDs; test
#                          only) -> build/qemu-vtd
#   make vtd-ir            kernel (option on) + test root task -> build/vtd/
#   make vtd-ir-run        boot it, run the tests, PASS/FAIL (log build/vtd/run-<kind>-<config>.log)
#   make vtd-ir-run-stock  the same on the stock QEMU: only the known emulator gaps may fail
#   VTD_KIND=x1            the X1 kernel configuration (KernelVTX): needs VTD_ACCEL=kvm (nested VT-x)
#   VTD_KIND=gd / x1gd     spark / x1 + KernelVTDGuestDMA (kernel-patches/vtx/0017, P3): the test also
#                          maps 2 MiB frames for a device; VTD_CM=1 runs the IOMMU in caching mode
#   VTD_CONFIG=release     release kernel
#   make vtd-ir-mutants    self-check: kernels with one deliberate defect each must FAIL
#   make vtd-identical     the kernels without the option (Spark, SVM, X1, G1; debug and release)
#                          are byte-identical with and without 0015
#   make vtd-gd-identical  the same for 0017 (KernelVTDGuestDMA, P3), + the E2 kernel (KernelVTDIntRemap)
#   make vtd-gd-mutants    kernels with one defect each in 0017 must FAIL the gd test (VTD_KIND=gd)
VTD_BUILD   := $(BUILD)/vtd
VTD_KIND    ?= spark
VTD_CONFIG  ?= debug
VTD_ACCEL   ?= $(if $(filter x1 x1gd,$(VTD_KIND)),kvm,tcg)
VTD_KDIR    := $(VTD_BUILD)/kernel-$(VTD_KIND)-$(VTD_CONFIG)
VTD_IMG     := $(VTD_BUILD)/irtest-$(VTD_KIND)-$(VTD_CONFIG).elf
VTD_KOPTS_spark := -DKernelVTDIntRemap=ON
VTD_KOPTS_x1    := -DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF -DKernelVTDIntRemap=ON
VTD_KOPTS_gd    := -DKernelVTDIntRemap=ON -DKernelVTDGuestDMA=ON
VTD_KOPTS_x1gd  := $(VTD_KOPTS_x1) -DKernelVTDGuestDMA=ON
VTD_TIMEOUT ?= 600

.PHONY: vtd-qemu vtd-ir vtd-ir-run vtd-ir-run-stock vtd-ir-mutants vtd-identical vtd-gd-identical vtd-gd-mutants vtd-clean

vtd-qemu:
	JOBS=$(JOBS) scripts/vtd/build-qemu.sh

vtd-ir:
	scripts/vtd/prepare-src.sh $(VTD_BUILD)/src/seL4
	JOBS=$(JOBS) scripts/svm/build-kernel.sh $(VTD_BUILD)/src/seL4 $(VTD_KDIR) $(VTD_CONFIG) $(VTD_KOPTS_$(VTD_KIND))
	scripts/vtd/build-test.sh $(VTD_KDIR) $(VTD_IMG)
	rm -rf $(VTD_KDIR)/build

vtd-ir-run:
	@test -f $(VTD_IMG) || { echo "no $(VTD_IMG): run 'make vtd-ir' first"; exit 1; }
	VTD_ACCEL=$(VTD_ACCEL) VTD_CM=$(VTD_CM) python3 -I tests/vtd/run.py $(VTD_KDIR)/sel4_32.elf $(VTD_IMG) \
		$(VTD_BUILD)/run-$(VTD_KIND)-$(VTD_CONFIG)-$(VTD_ACCEL)$(if $(filter 1,$(VTD_CM)),-cm).log $(VTD_TIMEOUT)

vtd-ir-run-stock:
	@test -f $(VTD_IMG) || { echo "no $(VTD_IMG): run 'make vtd-ir' first"; exit 1; }
	VTD_ACCEL=$(VTD_ACCEL) python3 -I tests/vtd/run.py --stock $(VTD_KDIR)/sel4_32.elf $(VTD_IMG) \
		$(VTD_BUILD)/run-$(VTD_KIND)-$(VTD_CONFIG)-$(VTD_ACCEL)-stock.log $(VTD_TIMEOUT)

vtd-ir-mutants:
	JOBS=$(JOBS) scripts/vtd/mutants.sh $(VTD_BUILD)/mutants

vtd-identical:
	JOBS=$(JOBS) scripts/vtd/check-identical.sh $(VTD_BUILD)/identical

vtd-gd-identical:
	VTD_PATCH=0017 JOBS=$(JOBS) scripts/vtd/check-identical.sh $(VTD_BUILD)/identical-gd

vtd-gd-mutants:
	VTD_MUTANTS=gd JOBS=$(JOBS) scripts/vtd/mutants.sh $(VTD_BUILD)/mutants-gd

vtd-clean:
	rm -rf $(VTD_BUILD)

# ---- V5a: Linux guest on AMD SVM (docs/V5A_AMD_LINUX.md) -------------------------------------
# Our seL4 with the SVM backend (kernel-patches/svm) + libvmm with an SVM backend (v5/patches),
# libvmm's x86 virtio-pci system (virtio console/blk/net via sDDF), QEMU TCG -cpu EPYC,+svm,+npt.
# Needs x86_64-elf-gcc, cmake, iasl (brew install acpica), python3.14.
#   make v5-amd          SDK -> build/v5/sdk, libvmm -> build/v5/libvmm, image -> out/v5/loader-amd.img
#   make v5-amd-run      boot, log in, check the guest sees no SVM/VMX, ping + HTTP to the host,
#                        disk write/remount/read (+ check on the host), VCPU state save/overwrite/
#                        restore/compare after a VM exit and from a notification (debug only),
#                        VM exit statistics; PASS/FAIL
#   make v5-amd-shell    interactive console (Ctrl-A x quits QEMU)
#   V5_CONFIG=release    release kernel (no kernel/VMM debug output); V5_CPU='EPYC-Genoa,+svm,+npt'
#   V5_DEADLINE=0        guest timers through the sDDF timer driver only (as before kernel-patches/svm/0012);
#                        default 1: kernel KernelX86SVMDeadline + libvmm 0007, guest deadlines ride on VMEnter
#                        (docs/SVM_DEADLINE_DESIGN.md). Switching rebuilds the SDK.
#   make v5-clean        remove build/v5 and out/v5
# All timings are QEMU TCG emulation on a development machine, not hardware.
V5_BUILD     := $(BUILD)/v5
V5_OUT       := $(ROOT)/out/v5
V5_CONFIG    ?= debug
V5_SFX       := $(if $(filter debug,$(V5_CONFIG)),,-$(V5_CONFIG))
V5_SDK       := $(V5_BUILD)/sdk
V5_BOARD     := x86_64_generic_svm
V5_KERNEL    := $(V5_SDK)/board/$(V5_BOARD)/$(V5_CONFIG)/elf/sel4_32.elf
V5_LIBVMM    := $(V5_BUILD)/libvmm
V5_SYS       := $(V5_BUILD)/sys-$(V5_CONFIG)
V5_IMG       := $(V5_OUT)/loader-amd$(V5_SFX).img
V5_GUEST     := $(ROOT)/vendor/guest-images/x86_64
V5_LINUX     := $(V5_GUEST)/ad68a1c839149465454d059b32fb2a3593404268-linux/bzImage
V5_INITRD    := $(V5_GUEST)/a0b53ecb5c7d68a1c89b843d3ad07508ba9af9a3-rootfs.cpio.gz/rootfs.cpio.gz
V5_CPU       ?= EPYC,+svm,+npt
V5_DISK      := $(V5_OUT)/blk_storage
V5_TIMEOUT   ?= 300
V5_STEPS     ?= scripts/v5/steps/amd$(V5_SFX).json
V5_CFLAGS    ?=
V5_DEADLINE  ?= 1
V5_SDK_KOPTS := $(if $(filter 1,$(V5_DEADLINE)),-DKernelX86SVMDeadline=ON)
V5_KSTAMP    := $(V5_BUILD)/.kernel-deadline-$(V5_DEADLINE)
override V5_CFLAGS += $(if $(filter 1,$(V5_DEADLINE)),-DLIBVMM_SVM_DEADLINE)
V5_QEMU_DEV  := -drive file=$(V5_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
	-device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0

.PHONY: v5-amd v5-amd-run v5-amd-shell v5-clean

v5-amd: $(V5_IMG)

$(V5_KSTAMP):
	@mkdir -p $(V5_BUILD) && rm -f $(V5_BUILD)/.kernel-deadline-* && touch $@

$(V5_KERNEL): $(wildcard kernel-patches/svm/*.patch) scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) scripts/v5/make-sdk.sh scripts/svm/prepare-src.sh \
		scripts/svm/build-kernel.sh $(V5_KSTAMP)
	SDK_KOPTS="$(V5_SDK_KOPTS)" JOBS=$(JOBS) scripts/v5/make-sdk.sh $(V5_CONFIG)

$(V5_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch) scripts/v5/prepare-libvmm.sh
	scripts/v5/prepare-libvmm.sh $(V5_LIBVMM)
	touch $@

$(V5_LINUX) $(V5_INITRD):
	scripts/v5/fetch-guest.sh

$(V5_IMG): $(V5_KERNEL) $(V5_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard v5/*.c v5/*.py v5/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(V5_SYS) $(V5_OUT)
	$(MAKE) -s -C $(V5_SYS) -f $(ROOT)/v5/v5.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(V5_SDK) MICROKIT_BOARD=$(V5_BOARD) MICROKIT_CONFIG=$(V5_CONFIG) BUILD_DIR=$(V5_SYS) \
		LIBVMM=$(V5_LIBVMM) SDDF=$(V5_LIBVMM)/dep/sddf V5_SRC=$(ROOT)/v5 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"V5_CFLAGS=$(V5_CFLAGS)" > $(V5_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(V5_SYS)/build.log | head -40; exit 1; }
	cp $(V5_SYS)/loader.img $@
	cp $(V5_KERNEL) $(V5_OUT)/sel4_32$(V5_SFX).elf
	cp $(V5_SYS)/report.txt $(V5_OUT)/report-amd$(V5_SFX).txt
	@ls -la $@

v5-amd-run:
	@test -f $(V5_IMG) || { echo "no $(V5_IMG): run 'make v5-amd' first"; exit 1; }
	@rm -f $(V5_DISK) && $(SDDF)/tools/mkvirtdisk $(V5_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/v5/run_amd.py --img $(V5_IMG) --kernel $(V5_OUT)/sel4_32$(V5_SFX).elf --cpu '$(V5_CPU)' \
		--steps $(V5_STEPS) --timeout $(V5_TIMEOUT) --http \
		--log $(V5_OUT)/run-amd$(V5_SFX).log --result $(V5_OUT)/run-amd$(V5_SFX).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(V5_DISK)@@1M ::/v5.txt | grep -q "UNO_V5_DISK_2_$$TOKEN"' \
		-- $(V5_QEMU_DEV)

v5-amd-shell:
	@test -f $(V5_IMG) || { echo "no $(V5_IMG): run 'make v5-amd' first"; exit 1; }
	@test -f $(V5_DISK) || $(SDDF)/tools/mkvirtdisk $(V5_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	qemu-system-x86_64 -machine pc -accel tcg -cpu '$(V5_CPU)' -m size=2G -nographic -serial mon:stdio -vga none \
		-kernel $(V5_OUT)/sel4_32$(V5_SFX).elf -initrd $(V5_IMG) $(V5_QEMU_DEV)

v5-clean:
	rm -rf $(V5_BUILD) $(V5_OUT)

# ---- P1: Linux guest with a passed-through PCI device on AMD (docs/P1_PASSTHROUGH_DESIGN.md) --
# The V5a service-VM system, but on QEMU q35 behind the AMD IOMMU (amd-iommu needs q35; -machine pc
# has none). Reuses the V5a SDK and libvmm tree. First milestone is variant 2 (design §8a): a
# passed-through virtio-blk-pci the guest already has a driver for. This target starts as a q35 port
# of V5a to establish the base; the passthrough device, config shadow and static IOMMU domain land on
# top. All timings are QEMU TCG emulation, not hardware.
#   make p1-amd          SDK with KernelAMDVi -> build/p1/sdk, image -> out/p1/loader-amd.img (libvmm: V5a + p1/patches)
#   make p1-amd-run      boot on q35 (+ amd-iommu once wired), guest checks; PASS/FAIL
#   P1_MACHINE=q35       QEMU machine (default q35); P1_IOMMU= QEMU IOMMU (default amd-iommu, DMA + IR remapping)
#   P1_STEPS=...         scenario (default scripts/p1/steps/pt.json; probe.json = boot + device probe only)
#   make p1-nodomain-run the same system without the device's IOMMU domain: every DMA refused (negative check)
#   make p1-check        p1-amd + p1-amd-run + p1-nodomain-run
#   make p1-clean        remove build/p1 and out/p1
P1_BUILD     := $(BUILD)/p1
P1_OUT       := $(ROOT)/out/p1
P1_CONFIG    ?= debug
P1_SFX       := $(if $(filter debug,$(P1_CONFIG)),,-$(P1_CONFIG))
P1_SDK       := $(P1_BUILD)/sdk
P1_BOARD     := x86_64_generic_svm
P1_KERNEL    := $(P1_SDK)/board/$(P1_BOARD)/$(P1_CONFIG)/elf/sel4_32.elf
P1_LIBVMM    := $(P1_BUILD)/libvmm
P1_DOMAIN    ?= on
P1_DSFX      := $(if $(filter off,$(P1_DOMAIN)),-nodomain,)
P1_SYS       := $(P1_BUILD)/sys-$(P1_CONFIG)$(P1_DSFX)
P1_IMG       := $(P1_OUT)/loader-amd$(P1_SFX)$(P1_DSFX).img
P1_CPU       ?= EPYC,+svm,+npt
P1_MACHINE   ?= q35
P1_IOMMU     ?= -device amd-iommu,intremap=on,dma-remap=on
P1_DISK      := $(P1_OUT)/blk_storage
P1_TIMEOUT   ?= 600
P1_CFLAGS    ?=
# as V5a: the guest deadline on VMEnter (kernel-patches/svm/0012 + libvmm v5/0007), P1_DEADLINE=0 without
P1_DEADLINE  ?= 1
P1_KSTAMP    := $(P1_BUILD)/.kernel-deadline-$(P1_DEADLINE)
override P1_CFLAGS += $(if $(filter 1,$(P1_DEADLINE)),-DLIBVMM_SVM_DEADLINE)
P1_STEPS     ?= scripts/p1/steps/pt.json
# the passed-through device: a real PCI device of QEMU at host 00:07.0, modern virtio only (no I/O BAR),
# no MSI-X (INTx through the IOAPIC) for the first milestone. iommu_platform=on: QEMU's virtio devices
# otherwise DMA straight to system memory, around the IOMMU (real devices and QEMU's NVMe never do);
# without it the device read host memory at the guest's physical addresses.
P1_QEMU_DEV  := -drive file=$(P1_DISK),format=raw,if=none,id=pt \
	-device virtio-blk-pci,drive=pt,addr=0x7,disable-legacy=on,vectors=0,iommu_platform=on

.PHONY: p1-amd p1-amd-run p1-amd-shell p1-clean p1-nodomain-run p1-check

p1-amd: $(P1_IMG)

# libvmm: the V5a tree (v5/patches) + p1/patches/libvmm (configuration space of passed-through devices)
$(P1_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch p1/patches/libvmm/*.patch) \
		scripts/v5/prepare-libvmm.sh
	scripts/v5/prepare-libvmm.sh $(P1_LIBVMM)
	git -C $(P1_LIBVMM) -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date \
		$(ROOT)/p1/patches/libvmm/*.patch
	touch $@

# The V5a SDK recipe with the AMD IOMMU backend in the kernel (kernel-patches/amdvi, KernelAMDVi=ON)
$(P1_KSTAMP):
	@mkdir -p $(P1_BUILD) && rm -f $(P1_BUILD)/.kernel-deadline-* && touch $@

$(P1_KERNEL): $(P1_KSTAMP) $(wildcard kernel-patches/svm/*.patch kernel-patches/amdvi/*.patch) scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) scripts/v5/make-sdk.sh \
		scripts/amdvi/prepare-src.sh scripts/svm/prepare-src.sh scripts/svm/build-kernel.sh
	SDK_WORK=$(P1_BUILD) SDK_PREPARE=$(ROOT)/scripts/amdvi/prepare-src.sh SDK_KOPTS="-DKernelAMDVi=ON $(if $(filter 1,$(P1_DEADLINE)),-DKernelX86SVMDeadline=ON)" \
		JOBS=$(JOBS) scripts/v5/make-sdk.sh $(P1_CONFIG)

# the Microkit tool with p1/patches/microkit (2 MiB frames in an I/O address space on AMD-Vi)
$(P1_SDK)/.tool-ok: $(P1_KERNEL) $(wildcard p1/patches/microkit/*.patch) scripts/p1/make-tool.sh
	scripts/p1/make-tool.sh $(P1_SDK)
	touch $@

$(P1_IMG): $(P1_KERNEL) $(P1_SDK)/.tool-ok $(P1_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard p1/*.c p1/*.py p1/*.mk) FORCE
	@mkdir -p $(P1_SYS) $(P1_OUT)
	$(MAKE) -s -C $(P1_SYS) -f $(ROOT)/p1/p1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(P1_SDK) MICROKIT_BOARD=$(P1_BOARD) MICROKIT_CONFIG=$(P1_CONFIG) BUILD_DIR=$(P1_SYS) \
		LIBVMM=$(P1_LIBVMM) SDDF=$(P1_LIBVMM)/dep/sddf P1_SRC=$(ROOT)/p1 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init" \
		"P1_CFLAGS=$(P1_CFLAGS)" "P1_META_ARGS=--pt-domain $(P1_DOMAIN)" > $(P1_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(P1_SYS)/build.log | head -40; exit 1; }
	cp $(P1_SYS)/loader.img $@
	cp $(P1_KERNEL) $(P1_OUT)/sel4_32$(P1_SFX).elf
	cp $(P1_SYS)/report.txt $(P1_OUT)/report-amd$(P1_SFX).txt
	@ls -la $@

p1-amd-run:
	@test -f $(P1_IMG) || { echo "no $(P1_IMG): run 'make p1-amd' first"; exit 1; }
	@rm -f $(P1_DISK) && truncate -s 16M $(P1_DISK)
	python3 -I scripts/v5/run_amd.py --img $(P1_IMG) --kernel $(P1_OUT)/sel4_32$(P1_SFX).elf --cpu '$(P1_CPU)' \
		--machine '$(P1_MACHINE)' --steps $(P1_STEPS) --timeout $(P1_TIMEOUT) \
		--log $(P1_OUT)/run-amd$(P1_SFX).log --result $(P1_OUT)/run-amd$(P1_SFX).json \
		$(if $(filter %pt.json,$(P1_STEPS)),--post-cmd '[ "$$(dd if=$(P1_DISK) bs=65536 skip=16 count=16 2>/dev/null | sha256sum)" = "$$(yes UNO_P1_$$TOKEN | head -c 1048576 | sha256sum)" ] && echo "[p1] host side: the bytes the guest wrote are in the disk image"') \
		-- $(P1_IOMMU) $(P1_QEMU_DEV); \
	rc=$$?; grep -a "P1PT|" $(P1_OUT)/run-amd$(P1_SFX).log; \
	if [ "$(filter %pt.json,$(P1_STEPS))" ] && ! grep -aq "P1PT|device INTx arrives on host IOAPIC pin" $(P1_OUT)/run-amd$(P1_SFX).log; then \
		echo "[p1] FAIL: the device's interrupt never reached the VMM"; rc=1; fi; exit $$rc

# Negative check: the same system without the device's IOMMU domain. The guest driver still binds
# the disk (registers are in the BAR), but the IOMMU must refuse every DMA of the device: a page fault at
# a guest RAM address, not one successful translation for 00:07.0 in the whole run, the disk untouched.
p1-nodomain-run:
	$(MAKE) --no-print-directory p1-amd P1_DOMAIN=off
	@rm -f $(P1_DISK) && truncate -s 16M $(P1_DISK)
	python3 -I scripts/v5/run_amd.py --img $(P1_OUT)/loader-amd$(P1_SFX)-nodomain.img \
		--kernel $(P1_OUT)/sel4_32$(P1_SFX).elf --cpu '$(P1_CPU)' --machine '$(P1_MACHINE)' \
		--steps scripts/p1/steps/nodomain.json --timeout $(P1_TIMEOUT) \
		--log $(P1_OUT)/run-nodomain$(P1_SFX).log --result $(P1_OUT)/run-nodomain$(P1_SFX).json \
		-- -device amd-iommu,intremap=on,dma-remap=on -trace amdvi_page_fault -trace amdvi_translation_result \
		-trace amdvi_iotlb_hit $(P1_QEMU_DEV); \
	rc=$$?; L=$(P1_OUT)/run-nodomain$(P1_SFX).log; \
	n=$$(grep -a -c "amdvi_page_fault" $$L); \
	t=$$(grep -a -E "(translation_result|iotlb_hit).*devid:? 00:07\.0" $$L | grep -a -v -c "hpa 0x0$$"); \
	echo "[p1] no domain: $$n IOMMU page faults, $$t successful translations for 00:07.0 (refused ones are traced with hpa 0x0)"; \
	[ "$$n" -gt 0 ] && [ "$$t" = 0 ] || { echo "[p1] FAIL: the device's DMA was not refused"; rc=1; }; \
	[ -z "$$(od -An -v -tx1 $(P1_DISK) | tr -d ' \n0')" ] || { echo "[p1] FAIL: the disk image changed"; rc=1; }; \
	exit $$rc

# Everything P1 checks in the emulator: passthrough scenario, then the no-domain negative check
p1-check:
	$(MAKE) --no-print-directory p1-amd p1-amd-run
	$(MAKE) --no-print-directory p1-nodomain-run

p1-clean:
	rm -rf $(P1_BUILD) $(P1_OUT)

# ---- P2: MSI-X of the passed-through device (docs/P2_REPORT.md) ---------------------------------
# The P1 image (p1/msix.c is in it) with the device's MSI-X switched on in QEMU (vectors=4): the guest
# programs the table, which the VMM traps; the device sends only the host vectors issued for 00:07.0 and
# the VMM injects the guest's vectors. QEMU traces the IOMMU's interrupt remapping; scripts/p2/check-ir.py
# checks that every interrupt of 00:07.0 that went through had an issued vector and the test's foreign
# ones were dropped. Emulator (QEMU TCG), not hardware.
#   make p2-msix-run     scenario scripts/p2/steps/msix.json: DMA + sha256, interrupts only by MSI-X, mask and
#                        unmask by the guest, vector moved on the fly, foreign/unissued vectors dropped,
#                        config-change vector; then the trace check
#   make p2-msix-check   p1-amd + p2-msix-run + the P1 runs (INTx, no domain) on the same image
P2_QEMU_DEV  := -drive file=$(P1_DISK),format=raw,if=none,id=pt \
	-device virtio-blk-pci,drive=pt,addr=0x7,disable-legacy=on,vectors=4,iommu_platform=on
P2_STEPS     ?= scripts/p2/steps/msix.json
# only the IOMMU's refusals of an interrupt (tracing every remapped one slows the guest's boot tenfold)
P2_TRACE     ?= -trace amdvi_ir_target_abort -trace amdvi_ir_err

.PHONY: p2-msix-run p2-msix-check

p2-msix-run:
	@test -f $(P1_IMG) || { echo "no $(P1_IMG): run 'make p1-amd' first"; exit 1; }
	@rm -f $(P1_DISK) && truncate -s 16M $(P1_DISK)
	python3 -I scripts/v5/run_amd.py --img $(P1_IMG) --kernel $(P1_OUT)/sel4_32$(P1_SFX).elf --cpu '$(P1_CPU)' \
		--machine '$(P1_MACHINE)' --steps $(P2_STEPS) --timeout $(P1_TIMEOUT) \
		--log $(P1_OUT)/run-msix$(P1_SFX).log --result $(P1_OUT)/run-msix$(P1_SFX).json \
		--post-cmd '[ "$$(dd if=$(P1_DISK) bs=65536 skip=16 count=16 2>/dev/null | sha256sum)" = "$$(yes UNO_P1_$$TOKEN | head -c 1048576 | sha256sum)" ] && echo "[p2] host side: the bytes the guest wrote are in the disk image"' \
		-- $(P1_IOMMU) $(P2_TRACE) $(P2_QEMU_DEV); \
	rc=$$?; grep -a -E "P1PT\||P1MSI\|" $(P1_OUT)/run-msix$(P1_SFX).log; \
	python3 -I scripts/p2/check-ir.py $(P1_OUT)/run-msix$(P1_SFX).log || rc=1; exit $$rc

p2-msix-check:
	$(MAKE) --no-print-directory p1-amd p2-msix-run
	$(MAKE) --no-print-directory p1-amd-run
	$(MAKE) --no-print-directory p1-nodomain-run

# ---- X1: Linux guest on Intel VT-x (docs/X1_G1_HW.md) ----------------------------------------
# Our seL4 (same source as V5a: spark patches + kernel-patches/svm, configured WITHOUT KernelX86SVM)
# + libvmm's VMX backend (the V5a libvmm tree + x1/patches), the same virtio-pci system as V5a.
# VT-x does not exist in QEMU TCG: the run targets use QEMU+KVM with nested virtualisation
# (-accel kvm -cpu host,+vmx) on an Intel host with kvm_intel.nested=Y. Nested, NOT hardware.
#   make x1-intel          SDK -> build/x1/sdk, libvmm -> build/x1/libvmm, image -> out/x1/loader-intel.img
#   make x1-intel-run      boot, log in, check the guest sees no VMX/SVM, ping + HTTP to the host,
#                          disk write/remount/read (+ check on the host), VM exit statistics; PASS/FAIL
#   make x1-intel-run10    the same X1_RUNS times in a row (default 10), stops at the first FAIL
#   make x1-intel-shell    interactive console (Ctrl-A x quits QEMU)
#   X1_CONFIG=release      release kernel (no kernel/VMM debug output)
#   X1_DEADLINE=0          the VMM writes the VMX-preemption timer itself (WriteVMCS after every VM exit, as
#                          before kernel-patches/vtx/0013); default 1: kernel KernelX86VTXDeadline + libvmm
#                          x1/patches/libvmm/0009, guest deadlines ride on VMEnter (docs/VMX_DEADLINE_REPORT.md).
#                          Also for x2-vmx and x2-vmx-smp/-hotplug. Switching rebuilds the SDK; the VMM builds
#                          of X1_DEADLINE=0 live in their own directories (sys-<config>-nodl)
#   make x1-clean          remove build/x1 and out/x1
X1_BUILD     := $(BUILD)/x1
X1_OUT       := $(ROOT)/out/x1
X1_CONFIG    ?= debug
X1_SFX       := $(if $(filter debug,$(X1_CONFIG)),,-$(X1_CONFIG))
X1_SDK       := $(X1_BUILD)/sdk
X1_BOARD     := x86_64_generic_vtx
X1_KERNEL    := $(X1_SDK)/board/$(X1_BOARD)/$(X1_CONFIG)/elf/sel4_32.elf
X1_LIBVMM    := $(X1_BUILD)/libvmm
X1_DEADLINE  ?= 1
X1_KSTAMP    := $(X1_BUILD)/.kernel-deadline-$(X1_DEADLINE)
X1_DLSFX     := $(if $(filter 1,$(X1_DEADLINE)),,-nodl)
X1_SYS       := $(X1_BUILD)/sys-$(X1_CONFIG)$(X1_DLSFX)
X1_IMG       := $(X1_OUT)/loader-intel$(X1_SFX).img
X1_ACCEL     ?= kvm
X1_CPU       ?= host,+vmx
X1_MEM       ?= 2G
X1_DISK      := $(X1_OUT)/blk_storage
X1_TIMEOUT   ?= 180
X1_RUNS      ?= 10
X1_TAG       ?=
X1_CFLAGS    ?=
X1_STEPS     ?= scripts/x1/steps/intel$(X1_SFX).json
override X1_CFLAGS += $(if $(filter 1,$(X1_DEADLINE)),-DLIBVMM_VMX_DEADLINE)
X1_QEMU_DEV  := -drive file=$(X1_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
	-device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0

.PHONY: x1-intel x1-intel-run x1-intel-run10 x1-intel-shell x1-clean

x1-intel: $(X1_IMG)

$(X1_KSTAMP):
	@mkdir -p $(X1_BUILD) && rm -f $(X1_BUILD)/.kernel-deadline-* && touch $@

$(X1_KERNEL): $(wildcard kernel-patches/svm/*.patch kernel-patches/vtx/*.patch) scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) scripts/x1/make-sdk.sh scripts/svm/prepare-src.sh \
		scripts/svm/build-kernel.sh $(X1_KSTAMP)
	X1_DEADLINE=$(X1_DEADLINE) JOBS=$(JOBS) scripts/x1/make-sdk.sh $(X1_CONFIG)

$(X1_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch) \
		scripts/v5/prepare-libvmm.sh scripts/x1/prepare-libvmm.sh
	scripts/x1/prepare-libvmm.sh $(X1_LIBVMM)
	touch $@

$(X1_IMG): $(X1_KERNEL) $(X1_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard x1/*.c x1/*.py x1/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(X1_SYS) $(X1_OUT)
	@[ ! $(X1_KERNEL) -nt $(X1_SYS)/loader.img ] || rm -f $(X1_SYS)/loader.img  # relink with a rebuilt kernel
	$(MAKE) -s -C $(X1_SYS) -f $(ROOT)/x1/x1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X1_SDK) MICROKIT_BOARD=$(X1_BOARD) MICROKIT_CONFIG=$(X1_CONFIG) BUILD_DIR=$(X1_SYS) \
		LIBVMM=$(X1_LIBVMM) SDDF=$(X1_LIBVMM)/dep/sddf X1_SRC=$(ROOT)/x1 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"X1_CFLAGS=$(X1_CFLAGS)" > $(X1_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(X1_SYS)/build.log | head -40; exit 1; }
	cp $(X1_SYS)/loader.img $@
	cp $(X1_KERNEL) $(X1_OUT)/sel4_32$(X1_SFX).elf
	cp $(X1_SYS)/report.txt $(X1_OUT)/report-intel$(X1_SFX).txt
	@ls -la $@

x1-intel-run:
	@test -f $(X1_IMG) || { echo "no $(X1_IMG): run 'make x1-intel' first"; exit 1; }
	@rm -f $(X1_DISK) && $(SDDF)/tools/mkvirtdisk $(X1_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x1/run_x86.py --img $(X1_IMG) --kernel $(X1_OUT)/sel4_32$(X1_SFX).elf \
		--accel $(X1_ACCEL) --cpu '$(X1_CPU)' --mem $(X1_MEM) \
		--steps $(X1_STEPS) --timeout $(X1_TIMEOUT) --http \
		--log $(X1_OUT)/run-intel$(X1_SFX)$(X1_TAG).log --result $(X1_OUT)/run-intel$(X1_SFX)$(X1_TAG).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(X1_DISK)@@1M ::/x1.txt | grep -q "UNO_X1_DISK_2_$$TOKEN"' \
		-- $(X1_QEMU_DEV)

# Kernel entries per guest timer tick, X1_DEADLINE=0 against 1 (debug kernels with
# tests/vtx/count-entries.patch, own build dirs under X1_MEASURE_DIR; emulator, docs/VMX_DEADLINE_REPORT.md)
X1_MEASURE_DIR ?= $(BUILD)/x1-deadline-measure
.PHONY: x1-deadline-measure
x1-deadline-measure:
	JOBS=$(JOBS) scripts/x1/deadline-measure.sh $(X1_MEASURE_DIR)

x1-intel-run10:
	@test -f $(X1_IMG) || { echo "no $(X1_IMG): run 'make x1-intel' first"; exit 1; }
	@pass=0; for i in $$(seq 1 $(X1_RUNS)); do \
		if $(MAKE) --no-print-directory x1-intel-run X1_TAG=-$$i > $(X1_OUT)/run-intel$(X1_SFX)-$$i.out 2>&1; then \
			pass=$$((pass + 1)); echo "[x1] run $$i/$(X1_RUNS): PASS ($$(grep -a -m1 -o 'VM exits: [0-9]* total' $(X1_OUT)/run-intel$(X1_SFX)-$$i.log))"; \
		else echo "[x1] run $$i/$(X1_RUNS): FAIL"; tail -3 $(X1_OUT)/run-intel$(X1_SFX)-$$i.out; break; fi; \
	done; echo "[x1] x1-intel-run10 ($(X1_ACCEL), $(X1_CONFIG)): $$pass/$(X1_RUNS) PASS"; test $$pass = $(X1_RUNS)

x1-intel-shell:
	@test -f $(X1_IMG) || { echo "no $(X1_IMG): run 'make x1-intel' first"; exit 1; }
	@test -f $(X1_DISK) || $(SDDF)/tools/mkvirtdisk $(X1_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	qemu-system-x86_64 -machine pc -accel $(X1_ACCEL) -cpu '$(X1_CPU)' -smp 1 -m size=$(X1_MEM) -nographic \
		-serial mon:stdio -vga none -kernel $(X1_OUT)/sel4_32$(X1_SFX).elf -initrd $(X1_IMG) $(X1_QEMU_DEV)

x1-clean:
	rm -rf $(X1_BUILD) $(X1_OUT)

# ---- USB: xHCI driver on seL4/sDDF, x86 (usb/, docs/USB_XHCI.md) ---------------------------------
# A Microkit system of one PD `usb` = xHCI host library (usb/xhci.c, usb/usbh.h) + test class drivers (usb/usb_test.c), and the sDDF HPET
# timer driver; no VM. Kernel and sDDF tree are taken from existing builds (the X1 SDK and libvmm tree by
# default; USB_SDK= / USB_SDDF= point elsewhere, e.g. another worktree's build/s2/sdk and build/m1v/libvmm/dep/sddf).
#   make usb-qemu          image -> out/usb/loader.img (+ sel4_32.elf, report.txt)
#   make usb-qemu-run      QEMU "pc" with -device qemu-xhci (MSI on), usb-kbd on port 1, usb-net on port 2:
#                          scripts/usb/steps/qemu.json; PASS/FAIL, log out/usb/run.log
#   make usb-qemu-shell    interactive console (Ctrl-A x quits QEMU)
#   USB_ACCEL=tcg          QEMU TCG instead of KVM (default kvm; the system has no VM, so nothing is nested)
#   USB_IRQ=ioapic:10      legacy INTx on IOAPIC pin 10 instead of the device's MSI (USB_IRQ=none: polling)
#   USB_VARIANT=intel USB_BDF=00:14.0 USB_BAR=0xFB300000 USB_MMIO_SIZE=0x10000
#                          image for the Intel reference machine's own xHCI (8086:8d31; lspci -v -s 00:14.0 gives the BAR);
#                          out/usb-intel/, booted on the hardware by an operator, never from here
#   USB_QEMU_EXTRA='…'     more QEMU devices (-device usb-hub,… for the hub tests)
#   USB_WINDOW=pci USB_BDF=any
#                          the laptop image's way (docs/PCI_WINDOW.md): BAR0 through a window the capDL initialiser
#                          moves to the first xHCI controller it finds; needs an SDK built with
#                          manager/patches/rust-sel4/0002 (USB_SDK=build/m1v/sdk, make m1-sel4 M1S_VTX=1 builds it)
#   USB_CFG_IOPORT=none USB_IRQ=none (with USB_WINDOW=pci USB_BDF=any)
#                          the xHCI PD without the PCI configuration ports (M1 next to NVMe): no config space in the
#                          driver, the initialiser enables the controller, events polled every 10 ms (window_nocfg.json)
#   USB_XHCI_ADDR=0x5.0 USB_QEMU_BEFORE='-device e1000,addr=0x3.0'
#                          where QEMU puts the controller and devices in front of it (other BARs): the window
#                          image must still run, the fixed one refuses (make usb-qemu-window-check)
#   make usb-clean         remove build/usb and out/usb
USB_VARIANT  ?= qemu
USB_BUILD    := $(BUILD)/usb-$(USB_VARIANT)
USB_OUT      := $(ROOT)/out/usb-$(USB_VARIANT)
USB_CONFIG   ?= debug
USB_SDK      ?= $(X1_SDK)
USB_SDDF     ?= $(X1_LIBVMM)/dep/sddf
USB_BOARD    ?= x86_64_generic_vtx
USB_KERNEL   := $(USB_SDK)/board/$(USB_BOARD)/$(USB_CONFIG)/elf/sel4_32.elf
USB_SYS      := $(USB_BUILD)/sys-$(USB_CONFIG)
USB_IMG      := $(USB_OUT)/loader.img
USB_ACCEL    ?= kvm
USB_CPU      ?= $(if $(filter kvm,$(USB_ACCEL)),host$(comma)+vmx,qemu64)
USB_MEM      ?= 2G
USB_TIMEOUT  ?= 120
USB_IRQ      ?= msi
USB_BDF      ?= 00:04.0
USB_BAR      ?= 0xFEBFC000
USB_MMIO_SIZE ?= 0x4000
USB_WINDOW   ?= fixed
# USB_CFG_IOPORT=none: the PD gets no 0xCF8 (as next to the NVMe driver in M1, docs/USBNET.md §6): only with
# USB_WINDOW=pci USB_BDF=any USB_IRQ=none; the initialiser switches memory space and bus master on, the PD polls
USB_CFG_IOPORT ?= own
USB_CFLAGS   ?=
USB_STEPS    ?= $(if $(filter none,$(USB_CFG_IOPORT)),scripts/usb/steps/window_nocfg.json,$(if $(filter pci,$(USB_WINDOW)),scripts/usb/steps/window.json,scripts/usb/steps/qemu.json))
USB_QEMU_EXTRA ?=
USB_QEMU_BEFORE ?=
USB_XHCI_ADDR ?= 0x4.0
USB_MACHINE  ?= pc
USB_XHCI_BUS ?=
USB_QEMU_DEV := $(USB_QEMU_BEFORE) -device qemu-xhci,id=xhci,$(if $(USB_XHCI_BUS),bus=$(USB_XHCI_BUS)$(comma))addr=$(USB_XHCI_ADDR),msi=$(if $(filter msi,$(USB_IRQ)),on,off),msix=off,p2=4,p3=4 \
	-device usb-kbd,bus=xhci.0,port=1,id=kbd0 -netdev user,id=n0 -device usb-net,bus=xhci.0,port=2,netdev=n0,id=net0 $(USB_QEMU_EXTRA)

.PHONY: usb-qemu usb-qemu-run usb-qemu-shell usb-clean

usb-qemu: $(USB_IMG)

$(USB_IMG): $(wildcard usb/*.c usb/*.h usb/*.py usb/*.mk) $(PYTHON_VENV) FORCE
	@test -f $(USB_KERNEL) || { echo "no kernel $(USB_KERNEL): make x1-intel first, or set USB_SDK="; exit 1; }
	@test -d $(USB_SDDF)/drivers || { echo "no sDDF tree $(USB_SDDF): make x1-intel first, or set USB_SDDF="; exit 1; }
	@mkdir -p $(USB_SYS) $(USB_OUT)
	$(MAKE) -s -C $(USB_SYS) -f $(ROOT)/usb/usb.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(USB_SDK) MICROKIT_BOARD=$(USB_BOARD) MICROKIT_CONFIG=$(USB_CONFIG) BUILD_DIR=$(USB_SYS) \
		SDDF=$(USB_SDDF) USB_SRC=$(ROOT)/usb PYTHON=$(PYTHON_VENV) "USB_CFLAGS=$(USB_CFLAGS)" \
		"USB_META_ARGS=--irq $(USB_IRQ) --bdf $(USB_BDF) --bar $(USB_BAR) --mmio-size $(USB_MMIO_SIZE) --window $(USB_WINDOW) --cfg-ioport $(USB_CFG_IOPORT)" > $(USB_SYS)/build.log 2>&1 || { grep -E 'error|Error|assert' $(USB_SYS)/build.log | head -40; exit 1; }
	cp $(USB_SYS)/loader.img $@
	cp $(USB_KERNEL) $(USB_OUT)/sel4_32.elf
	cp $(USB_SYS)/report.txt $(USB_OUT)/report.txt
	@ls -la $@

usb-qemu-run:
	@test -f $(USB_IMG) || { echo "no $(USB_IMG): run 'make usb-qemu' first"; exit 1; }
	python3 -I scripts/x1/run_x86.py --img $(USB_IMG) --kernel $(USB_OUT)/sel4_32.elf \
		--accel $(USB_ACCEL) --cpu '$(USB_CPU)' --mem $(USB_MEM) --machine $(USB_MACHINE) \
		--steps $(USB_STEPS) --timeout $(USB_TIMEOUT) \
		--log $(USB_OUT)/run.log --result $(USB_OUT)/run.json \
		-- $(USB_QEMU_DEV)

usb-qemu-shell:
	@test -f $(USB_IMG) || { echo "no $(USB_IMG): run 'make usb-qemu' first"; exit 1; }
	qemu-system-x86_64 -machine pc -accel $(USB_ACCEL) -cpu '$(USB_CPU)' -smp 1 -m size=$(USB_MEM) -nographic \
		-serial mon:stdio -vga none -kernel $(USB_OUT)/sel4_32.elf -initrd $(USB_IMG) $(USB_QEMU_DEV)

# Hot plug/unplug through the QEMU monitor (steps send Ctrl-a c + device_del/device_add): a hub on port 3,
# usb-net removed and re-added, a keyboard added behind the hub and removed again.
usb-qemu-hotplug:
	$(MAKE) usb-qemu-run USB_STEPS=scripts/usb/steps/hotplug.json USB_TIMEOUT=150 \
		"USB_QEMU_EXTRA=-device usb-hub,bus=xhci.0,port=3,id=hub0 $(USB_QEMU_EXTRA)"

# SuperSpeed path: QEMU usb-storage on a USB3 root port (ports 1..4 of qemu-xhci), SCSI INQUIRY over SS bulk
usb-qemu-ss:
	@mkdir -p $(USB_OUT) && truncate -s 8M $(USB_OUT)/usbdisk.raw
	$(MAKE) usb-qemu-run USB_STEPS=scripts/usb/steps/ss.json \
		"USB_QEMU_EXTRA=-drive if=none,id=usbdisk,file=$(USB_OUT)/usbdisk.raw,format=raw -device usb-storage,bus=xhci.0,port=4,drive=usbdisk,id=msc0 $(USB_QEMU_EXTRA)"

# The stick's files (docs/V4_USB_FILES.md step 2): the real mass storage class driver (usb/msc.c) and usb/files.c in the
# stand PD, a polled host (USB_IRQ=none: the synchronous commands spin on usbh_poll), QEMU usb-storage on a USB3 root port
# with a disk that looks like the stick (GPT: an ESP-like partition 1 and UNO-FILES as partition 2, its GUID compiled
# into the PD). The PD writes stand.txt, stand-2.txt and report.html; afterwards scripts/usb/files_check.sh proves on the
# host that only partition 2 changed (byte for byte), fsck.fat -n is clean and the files read back. Out: out/usb-files/.
#   make usb-qemu-files            build + run + check (USB_SDK/USB_SDDF as for usb-qemu; needs sgdisk, mkfs.fat, mtools)
USB_FILES_DISK := $(ROOT)/out/usb-files/filesdisk.raw
.PHONY: usb-qemu-files
usb-qemu-files:
	@mkdir -p $(ROOT)/out/usb-files
	@set -e; G=$$(python3 -c 'import uuid; print(uuid.uuid4())'); echo "UNO-FILES GUID $$G"; \
	scripts/usb/files_disk.sh $(USB_FILES_DISK) $$G; \
	$(MAKE) --no-print-directory usb-qemu USB_VARIANT=files USB_IRQ=none \
		"USB_EXTRA_OBJS=msc.o lba_guard.o fat32w.o files.o" "USB_CFLAGS=-DUSBT_FILES -DUSBT_FILES_GUID=$$G $(USB_CFLAGS)"; \
	cp $(USB_FILES_DISK) $(USB_FILES_DISK).before; \
	$(MAKE) --no-print-directory usb-qemu-run USB_VARIANT=files USB_IRQ=none USB_STEPS=scripts/usb/steps/files.json USB_TIMEOUT=150 \
		"USB_QEMU_EXTRA=-drive if=none,id=usbdisk,file=$(USB_FILES_DISK),format=raw -device usb-storage,bus=xhci.0,port=4,drive=usbdisk,id=msc0 $(USB_QEMU_EXTRA)"; \
	scripts/usb/files_check.sh $(USB_FILES_DISK).before $(USB_FILES_DISK) $$G

# docs/PCI_WINDOW.md: one window image (USB_VARIANT=window, build/m1v/sdk) at three controller placements: QEMU's
# default 00:04.0, 00:05.0 with other devices in front (another BAR0), and behind a PCIe root port on q35
usb-qemu-window-check: USB_VARIANT := window
usb-qemu-window-check:
	$(MAKE) usb-qemu USB_VARIANT=window USB_WINDOW=pci USB_BDF=any USB_SDK=$(M1V_SDK) USB_SDDF=$(M1V_LIBVMM)/dep/sddf
	$(MAKE) usb-qemu-run USB_VARIANT=window USB_WINDOW=pci
	$(MAKE) usb-qemu-run USB_VARIANT=window USB_WINDOW=pci USB_XHCI_ADDR=0x5.0 \
		"USB_QEMU_BEFORE=-device e1000,addr=0x3.0 -device virtio-rng-pci,addr=0x4.0"
	$(MAKE) usb-qemu-run USB_VARIANT=window USB_WINDOW=pci USB_MACHINE=q35 USB_XHCI_ADDR=0x0 \
		"USB_QEMU_BEFORE=-device pcie-root-port,id=rp1,chassis=1,slot=1,addr=0x3.0" USB_XHCI_BUS=rp1

usb-clean:
	rm -rf $(USB_BUILD) $(USB_OUT)

# ---- G1: microbenchmarks on Intel VT-x (docs/X1_G1_HW.md) ------------------------------------
# A plain seL4 root task (g1/bench.c, no Microkit) that is its own VMM: cost of a VM exit, of a
# lazily mapped page (EPT violation -> VMM -> map -> resume), accuracy of MCS budgets and, with
# G1_NODES > 1, CPUID exits on several cores at once (the big kernel lock). The X1 kernel
# configuration, release by default. Output: out/g1/g1-<variant>.json (p50/p90/p99, sample counts).
# Run targets use QEMU+KVM with nested VT-x: the numbers are NESTED, NOT hardware.
#   make g1-bench            kernel + benchmark image -> build/g1
#   make g1-bench-run        run it, write the JSON, print the table
#   G1_NODES=4               SMP kernel with 4 nodes, QEMU -smp 4 (variant release-smp4)
#   G1_CONFIG=debug          debug kernel (slow paths, assertions: not for numbers)
#   G1_VTXFIX=0              kernel without kernel-patches/vtx (variant ...-nofix): shows the bug
#   G1_MCSFIX=0              kernel without kernel-patches/mcs (variant ...-nomcsfix): MCS budgets as upstream
#   G1_VTX_SKIP=0008,0010    kernel without those kernel-patches/vtx (variant ...-skip0008-0010)
#   G1_DEADLINE=1            kernel with KernelX86VTXDeadline (vtx/0013; variant ...-dl): + self-check DL
#   G1_KPATCH_EXTRA=a.patch  extra kernel patches after all others (variant ...-xa; tests/vtx/dl-mutants)
#   G1_KOPTS=-DKernel...     extra kernel cmake options for an experiment (variant ...-kopts)
#   G1_CFLAGS=-DG1_MCS_N=500 extra compiler flags for the benchmark (here: longer MCS budget runs)
G1_BUILD     := $(BUILD)/g1
G1_OUT       := $(ROOT)/out/g1
G1_CONFIG    ?= release
G1_NODES     ?= 1
G1_VTXFIX    ?= 1
G1_MCSFIX    ?= 1
G1_CFLAGS    ?=
G1_KOPTS     ?=
G1_VTX_SKIP  ?=
G1_SVM_SKIP  ?=
G1_DEADLINE  ?= 0
G1_KPATCH_EXTRA ?=
K1_COMMA     := ,
G1_VAR       := $(G1_CONFIG)$(if $(filter 1,$(G1_NODES)),,-smp$(G1_NODES))$(if $(filter 1,$(G1_VTXFIX)),,-nofix)$(if $(G1_VTX_SKIP),-skip$(subst $(K1_COMMA),-,$(G1_VTX_SKIP)))$(if $(G1_SVM_SKIP),-skipsvm$(subst $(K1_COMMA),-,$(G1_SVM_SKIP)))$(if $(filter 1,$(G1_MCSFIX)),,-nomcsfix)$(if $(filter 1,$(G1_DEADLINE)),-dl)$(if $(G1_KPATCH_EXTRA),-x$(basename $(notdir $(firstword $(G1_KPATCH_EXTRA)))))$(if $(G1_KOPTS),-kopts)
G1_KERNEL    := $(G1_BUILD)/kernel-$(G1_VAR)/sel4_32.elf
G1_IMG       := $(G1_BUILD)/g1bench-$(G1_VAR).elf
G1_ACCEL     ?= kvm
G1_CPU       ?= host,+vmx
G1_MEM       ?= 2G
G1_TIMEOUT   ?= 300

.PHONY: g1-bench g1-bench-run g1-clean

g1-bench:
	JOBS=$(JOBS) G1_VTXFIX=$(G1_VTXFIX) G1_VTX_SKIP='$(G1_VTX_SKIP)' G1_SVM_SKIP='$(G1_SVM_SKIP)' G1_MCSFIX=$(G1_MCSFIX) G1_DEADLINE=$(G1_DEADLINE) G1_KPATCH_EXTRA='$(G1_KPATCH_EXTRA)' G1_CFLAGS='$(G1_CFLAGS)' G1_KOPTS='$(G1_KOPTS)' scripts/g1/build.sh $(G1_CONFIG) $(G1_NODES)

g1-bench-run:
	@test -f $(G1_IMG) || { echo "no $(G1_IMG): run 'make g1-bench' first"; exit 1; }
	@mkdir -p $(G1_OUT)
	python3 -I scripts/x1/run_x86.py --img $(G1_IMG) --kernel $(G1_KERNEL) \
		--accel $(G1_ACCEL) --cpu '$(G1_CPU)' --smp $(G1_NODES) --mem $(G1_MEM) \
		--steps scripts/g1/steps.json --timeout $(G1_TIMEOUT) --collect 'G1|' \
		--log $(G1_OUT)/run-$(G1_VAR).log --result $(G1_OUT)/g1-$(G1_VAR).json; \
	rc=$$?; python3 -I scripts/g1/summary.py $(G1_OUT)/g1-$(G1_VAR).json && test $$rc = 0

g1-clean:
	rm -rf $(G1_BUILD) $(G1_OUT)

# Which kernel-patches/vtx change the SVM spike kernel or the Spark kernel (debug and release),
# patch by patch, byte for byte (scripts/vtx/check-identical.sh). Only VTX_EXPECTED may (default
# 0002 0003 0006, see scripts/vtx/check-identical.sh) and patches that change only the debug kernels.
#   make vtx-identical
.PHONY: vtx-identical
vtx-identical:
	JOBS=$(JOBS) scripts/vtx/check-identical.sh $(BUILD)/vtx-identical

# Does kernel-patches/vtx/0013 (VMEnter with a deadline, KernelX86VTXDeadline) change any kernel built
# without the option: X1/G1 (VMX, 1 and 4 nodes), SVM, SVM with KernelX86SVMDeadline, Spark; release
# byte for byte (scripts/vtx/check-deadline-identical.sh)
.PHONY: vtx-deadline-identical
vtx-deadline-identical:
	JOBS=$(JOBS) scripts/vtx/check-deadline-identical.sh $(BUILD)/vtx-deadline-identical

# Which kernels the K1 patches (svm/0008-0010, vtx/0008-0011) change: SVM, Spark, X1/G1 (VMX),
# debug and release, one patch at a time; the Spark kernel must stay byte for byte the same.
#   make k1-identical
.PHONY: k1-identical
k1-identical:
	JOBS=$(JOBS) scripts/k1/check-identical.sh $(BUILD)/k1-identical

# VERIFICATION_MAP item 4: the proven X64 kernel is untouched by kernel-patches/ (formal/x64/README.md).
# Four kernels in configs/X64_verified.cmake (upstream, + spark patches, + ours VT-x line, + ours AMD-Vi
# line) from the same directory; the preprocessed kernel, flags, symbol sizes and kernel.elf compared.
#   make x64-proven            (Docker on the dev machine ≈15 s; the report in build/x64-proven/REPORT.txt)
.PHONY: x64-proven
x64-proven:
	JOBS=$(JOBS) scripts/x64/check-proven.sh $(BUILD)/x64-proven

# The registry of formal checks (formal/REGISTRY.toml, formal/README.md): fields, files in git, staleness
# (a covered file changed after the reconciled commit), mutants, docs/FORMAL_PROVEN.md up to date.
# Light (git + python3, seconds): fine on the dev machine. The runs themselves: formal/run_all_mutants.sh, NOT on the dev machine.
.PHONY: formal-check formal-table
formal-check:
	python3 formal/registry_check.py
formal-table:
	python3 formal/registry_check.py --write-table

# Which kernels do svm/0013 and vtx/0012 (step MC, docs/SMP_MULTICORE_REPORT.md) change, byte for byte
# (SVM, Spark, X1/G1 on one node and on 4 nodes; debug and release)?
.PHONY: mc-identical
mc-identical:
	JOBS=$(JOBS) scripts/mc/check-identical.sh $(BUILD)/mc-identical

# The K1 self-check of G1 (selfcheck_k1) against G1 kernels without one of kernel-patches/vtx/0008-0011
# (nested KVM, NOT hardware; 0011 is only reported: nested KVM may hide it). docs/K1_HARDENING_REPORT.md
#   make vtx-mutants
.PHONY: vtx-mutants
vtx-mutants:
	JOBS=$(JOBS) scripts/vtx/mutants.sh

# The self-check DL of G1 (selfcheck_dl, G1_DEADLINE=1) against kernels with one deliberate mistake in
# kernel-patches/vtx/0013 (tests/vtx/dl-mutants; nested KVM, NOT hardware). docs/VMX_DEADLINE_REPORT.md
#   make vtx-dl-mutants
.PHONY: vtx-dl-mutants
vtx-dl-mutants:
	JOBS=$(JOBS) scripts/vtx/dl-mutants.sh

# The G1 self-check K2 (selfcheck_k2: failed VM entries, kernel-patches/vtx/0016) against the kernel
# without 0016 and against mutants of it (tests/vtx/k2-mutants; nested KVM, NOT hardware).
# docs/K2_REPORT.md
#   make k2-mutants
.PHONY: k2-mutants
k2-mutants:
	JOBS=$(JOBS) sh scripts/vtx/k2-mutants.sh

# selfcheck_k2 with vtx/0016 K2_REPEAT times (default 20) on one G1 build: G1_CONFIG, G1_NODES (default
# 2 here), G1_DEADLINE. Nested KVM, NOT hardware.
#   make k2-repeat [G1_NODES=4] [G1_DEADLINE=1] [K2_REPEAT=20]
.PHONY: k2-repeat
k2-repeat:
	JOBS=$(JOBS) sh scripts/vtx/k2-repeat.sh $(G1_CONFIG) $(if $(filter command line,$(origin G1_NODES)),$(G1_NODES),2) $(G1_DEADLINE)

# ---- M1: VM manager — the uno-ctl protocol and the manager model (docs/UNO_CTL.md, docs/M1_REPORT.md) ----
# A plain host: no seL4, no QEMU, no external crates, nothing downloaded (cargo --offline --locked).
#   make m1-test       the C/Rust numbers of cell.h compared (scripts/m1/check-consts.py), then
#                      build and run every test of manager/ (uno-ctl, vm-model, arena, seams): each command,
#                      garbage and truncated requests, the shared page changing during the read, seeded
#                      fuzzing, 1 000 cycles of create/destroy 50 VMs, flood. Summary + PASS/FAIL;
#                      full log in build/m1/test.log
#   M1_FUZZ_SCALE=10   ten times more fuzz inputs (default: 13 M parser inputs, 9 M manager steps)
#   M1_JOBS=6          build jobs and test threads (shared server: keep it at 6 or below)
#   M1_TIMEOUT=900     seconds after which a run that does not end is killed and reported as FAIL
#   make m1-clean      remove manager/target and build/m1
M1_DIR  := $(ROOT)/manager
M1_OUT  := $(BUILD)/m1
M1_JOBS ?= 6
M1_TIMEOUT ?= 900
# coreutils timeout kills the whole process group (cargo and the test binaries); absent on macOS
M1_LIMIT := $(if $(shell command -v timeout),timeout -k 10 $(M1_TIMEOUT),)

.PHONY: m1-test m1-npt-test m1-clean
# gap 5.1: the cell VMM's bookkeeping of a lazy RESTORE (manager/sys/cell_npt.c), on the host with an empty microkit.h
m1-npt-test:
	@mkdir -p $(M1_OUT)/npt-test && : > $(M1_OUT)/npt-test/microkit.h
	@cc -O1 -g -Wall -Werror -I$(M1_OUT)/npt-test -I$(ROOT)/s1 -I$(M1_DIR)/sys -o $(M1_OUT)/npt-test/test_cell_npt \
		$(M1_DIR)/sys/test_cell_npt.c $(M1_DIR)/sys/cell_npt.c
	@$(M1_OUT)/npt-test/test_cell_npt
	@# gap 5.1 step 2: the stand's mutant "a chunk goes to the guest before it is loaded" must be caught here too
	@cc -O1 -g -Wall -Werror -DCELL_LAZY_MUTANT_MAP_BEFORE_COPY -I$(M1_OUT)/npt-test -I$(ROOT)/s1 -I$(M1_DIR)/sys \
		-o $(M1_OUT)/npt-test/test_cell_npt_mutant $(M1_DIR)/sys/test_cell_npt.c $(M1_DIR)/sys/cell_npt.c
	@if $(M1_OUT)/npt-test/test_cell_npt_mutant >/dev/null 2>&1; then echo "cell_npt: the mutant was not caught"; exit 1; \
	else echo "cell_npt: the mutant (a chunk handed over before it is loaded) is caught"; fi

m1-test: m1-npt-test
	@mkdir -p $(M1_OUT)
	@python3 -I $(ROOT)/scripts/m1/check-consts.py $(M1_DIR)/sys/cell.h $(M1_DIR)/sel4/mgr/src
	@python3 -I $(ROOT)/scripts/m1/check-consts.py $(ROOT)/svm/uctl_dev.h $(M1_DIR)/sel4/mgr/src
	@python3 -I $(ROOT)/scripts/m1/check-consts.py --strip UNO_RING_ $(M1_DIR)/ring/uno_ring.h $(M1_DIR)/ring/src
	@start=$$(date +%s); cd $(M1_DIR) && { CARGO_BUILD_JOBS=$(M1_JOBS) $(M1_LIMIT) cargo test --locked --offline \
		--profile m1test --workspace --all-features -- --test-threads=$(M1_JOBS) --nocapture \
		> $(M1_OUT)/test.log 2>&1; rc=$$?; }; \
	grep -E '^(error|warning: unused|fuzz|churn|flipper|threads)|FAILED|panicked' $(M1_OUT)/test.log; \
	awk '/^test result:/ { p += $$4; f += $$6 } END { printf "M1 TESTS: %d passed, %d failed", p, f }' $(M1_OUT)/test.log; \
	echo " in $$(( $$(date +%s) - start )) s (with the build)"; \
	if [ $$rc -eq 124 ] || [ $$rc -eq 137 ]; then echo "M1 TESTS: killed after $(M1_TIMEOUT) s — a test does not end"; fi; \
	if [ $$rc -eq 0 ]; then echo "M1 TESTS: PASS (log: $(M1_OUT)/test.log)"; \
	else echo "M1 TESTS: FAIL (log: $(M1_OUT)/test.log)"; exit 1; fi

m1-clean:
	rm -rf $(M1_DIR)/target $(M1_OUT)

# ---- X2: SMP guest and VCPUs switched on and off at run time, AMD SVM (docs/X2_SMP_DESIGN.md) ----
# The V5a kernel and SDK board (build/v5/sdk, built on demand) + the Microkit tool with
# x2/patches/microkit (an x86 VM with several VCPUs) + libvmm = the V5a tree + x2/patches/libvmm,
# the V5a system with the VMM of x2/. QEMU TCG with an emulated AMD CPU, one host core:
# all VCPU threads share it. Emulation, NOT hardware.
#   make x2-smp            guest with 4 VCPUs, all online -> out/x2/loader-smp.img
#   make x2-smp-run        boot, nproc = 4, the V5a checks (no SVM in the guest, ping + HTTP, disk),
#                          load test on all CPUs with result check, timer + IPIs on every CPU; PASS/FAIL
#   make x2-hotplug        guest with 8 possible VCPUs, 2 online at boot -> out/x2/loader-hotplug.img
#   make x2-hotplug-run    the same checks with 2 CPUs, then: allow VCPU 2 and bring it online (time
#                          from the command to work done on the new CPU), load test, offline + forbid,
#                          load test, online again (+ one more), load test; PASS/FAIL
#   make x2-smp-shell / x2-hotplug-shell    interactive console (Ctrl-A x quits QEMU)
#   X2_CONFIG=release      release kernel; X2_VCPUS / X2_ONLINE override the VCPU counts (max 8;
#                          x2-smp X2_VCPUS=1 X2_ONLINE=1 is the single-VCPU path). Non-default
#                          counts get their own image, build dir and log: loader-smp-1v1on.img
#   make x2-check          all of it, every run twice (X2_REPEAT): smp 4 / 2 / 1 VCPUs, hotplug;
#                          X2_CHECK_VMX=1 adds x2-vmx, X2_CHECK_SVM=0 leaves out the SVM matrix.
#                          Summary in out/x2/check/summary.txt
#   make x2-clean          remove build/x2 and out/x2
#   X2_DEADLINE=0          guest timers through the sDDF timer driver only; default 1: every VCPU
#                          thread passes its own deadline with VMEnter (kernel-patches/svm/0012,
#                          x2/patches/libvmm/0002; needs the V5a kernel with V5_DEADLINE=1)
#   make x2-deadline-measure  kernel entries per guest timer tick, 4 VCPUs, X2_DEADLINE=0 vs 1
#                          (counting debug kernel; emulator figures; scripts/x2/deadline-measure.sh)
#   X2_NODES=N             seL4 with N host cores (SMP kernel, QEMU -smp N, multi-threaded TCG), VCPU
#                          threads on cores 1..N-1 round robin, VCPU 0 on core 1 (X2_VCPU_CPUS,
#                          X2_VCPU0_CPU override); core 0: the VMM's main thread and the drivers; default 1.
#                          Own kernel, SDK, image and log: loader-smp-n4.img (docs/SMP_MULTICORE_REPORT.md)
#   X2_KSKIP='svm/0013'    kernel without these patches (mutant; with X2_NODES, suffix -nosvm0013)
#   X2_KDIAG=1             + scripts/mc/diag-svm-irq.patch (debug kernel: who recorded a pending interrupt)
#   X2_LSKIP='x2/0003'     libvmm without these x2/patches/libvmm (mutant; own libvmm tree, suffix -nox20003)
#   X2_TICK_MIN_US other than 20000 gets its own image and log too (suffix -t0)
#   X2_QEMU_MC=1           run under the test QEMU of scripts/mc/build-qemu.sh (build/qemu-mc)
X2_BUILD     := $(BUILD)/x2
X2_OUT       := $(ROOT)/out/x2
X2_CONFIG    ?= debug
X2_SFX       := $(if $(filter debug,$(X2_CONFIG)),,-$(X2_CONFIG))
X2_NAME      ?= smp
X2_VCPUS_smp := 4
X2_ONLINE_smp := 4
X2_VCPUS_hotplug := 8
X2_ONLINE_hotplug := 2
X2_VCPUS     ?= $(X2_VCPUS_$(X2_NAME))
X2_ONLINE    ?= $(X2_ONLINE_$(X2_NAME))
X2_NODES     ?= 1
X2_KSKIP     ?=
X2_LSKIP     ?=
X2_TICK_MIN_US ?= 20000
X2_KDIAG     ?= 0
X2_KSFX      := $(foreach k,$(X2_KSKIP),-no$(subst /,,$(k)))$(if $(filter 1,$(X2_KDIAG)),-kdiag)
X2_NSFX      := $(if $(and $(filter 1,$(X2_NODES)),$(if $(X2_KSFX),,1)),,-n$(X2_NODES)$(X2_KSFX))
X2_LSFX      := $(foreach k,$(X2_LSKIP),-no$(subst /,,$(k)))
X2_TSFX      := $(if $(filter 20000,$(X2_TICK_MIN_US)),,-t$(X2_TICK_MIN_US))
X2_VSFX      := $(if $(filter $(X2_VCPUS_$(X2_NAME))/$(X2_ONLINE_$(X2_NAME)),$(X2_VCPUS)/$(X2_ONLINE)),,-$(X2_VCPUS)v$(X2_ONLINE)on)$(X2_NSFX)$(X2_LSFX)$(X2_TSFX)
X2_SDK       := $(X2_BUILD)/sdk$(X2_NSFX)
X2_V5SDK     := $(if $(X2_NSFX),$(X2_BUILD)/v5$(X2_NSFX)/sdk,$(V5_SDK))
X2_V5KERNEL  := $(if $(X2_NSFX),$(X2_V5SDK)/board/x86_64_generic_svm/$(X2_CONFIG)/elf/sel4_32.elf,$(V5_KERNEL))
X2_VCPU_CPUS ?= $(if $(filter 1,$(X2_NODES)),,$(shell seq -s, 1 $$(($(X2_NODES) - 1))))
# On several host cores the thread of VCPU 0 too goes to core 1: core 0 (the VMM's main thread, the
# drivers, every host device interrupt) runs no guest. Under QEMU TCG a guest on core 0 breaks
# (docs/SMP_MULTICORE_REPORT.md 6.1); X2_VCPU0_CPU=0 puts it back.
X2_VCPU0_CPU ?= $(if $(filter 1,$(X2_NODES)),,1)
X2_BOARD     := x86_64_generic_svm
X2_LIBVMM    := $(X2_BUILD)/libvmm$(X2_LSFX)
X2_SYS       := $(X2_BUILD)/sys-$(X2_NAME)$(X2_VSFX)-$(X2_CONFIG)
X2_IMG       := $(X2_OUT)/loader-$(X2_NAME)$(X2_VSFX)$(X2_SFX).img
X2_RUN       := $(X2_OUT)/run-$(X2_NAME)$(X2_VSFX)$(X2_SFX)
X2_CPU       ?= EPYC,+svm,+npt
X2_DISK      := $(X2_OUT)/blk_storage
X2_TIMEOUT   ?= 900
X2_CFLAGS    ?=
X2_DEADLINE  ?= 1
override X2_CFLAGS += $(if $(filter 1,$(X2_DEADLINE)),-DLIBVMM_SVM_DEADLINE)
# Emulation aid: the guest's local APIC timers fire at most every X2_TICK_MIN_US microseconds
# (the 1000 Hz tick of several VCPUs is more than QEMU TCG can deliver). 0 = exact timers.
X2_QEMU_DEV  := -drive file=$(X2_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
	-device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0

.PHONY: x2-smp x2-smp-run x2-smp-shell x2-hotplug x2-hotplug-run x2-hotplug-shell x2-image x2-run x2-shell x2-clean

x2-smp x2-hotplug: x2-%:
	@$(MAKE) --no-print-directory x2-image X2_NAME=$*
x2-smp-run x2-hotplug-run: x2-%-run:
	@$(MAKE) --no-print-directory x2-run X2_NAME=$*
x2-smp-shell x2-hotplug-shell: x2-%-shell:
	@$(MAKE) --no-print-directory x2-shell X2_NAME=$*

x2-image: $(X2_IMG)

$(X2_SDK)/.ok-$(X2_CONFIG): $(X2_V5KERNEL) $(wildcard x2/patches/microkit/*.patch) scripts/x2/make-sdk.sh
	X2_BOARD_SRC=$(X2_V5SDK) X2_SDK_DIR=$(X2_SDK) JOBS=$(JOBS) scripts/x2/make-sdk.sh $(X2_CONFIG)
	@touch $@

# the SMP SVM kernel for X2_NODES > 1 (and mutants, X2_KSKIP): the V5a SDK recipe in build/x2/v5-n<N>[-no…]
$(X2_BUILD)/v5-n%/sdk/board/x86_64_generic_svm/$(X2_CONFIG)/elf/sel4_32.elf: $(wildcard kernel-patches/svm/*.patch) \
		scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) scripts/v5/make-sdk.sh scripts/svm/prepare-src.sh scripts/svm/build-kernel.sh scripts/mc/diag-svm-irq.patch
	SDK_WORK=$(X2_BUILD)/v5-n$* SDK_KOPTS="$(V5_SDK_KOPTS) -DKernelMaxNumNodes=$(firstword $(subst -, ,$*)) -DKernelNumDomains=1" \
		KPATCH_SKIP='$(X2_KSKIP)' KPATCH_EXTRA='$(if $(filter 1,$(X2_KDIAG)),$(ROOT)/scripts/mc/diag-svm-irq.patch)' \
		JOBS=$(JOBS) scripts/v5/make-sdk.sh $(X2_CONFIG)

$(X2_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x2/patches/libvmm/*.patch x2/patches/libvmm-amd/*.patch \
		v13/patches/libvmm/*.patch x2/patches/libvmm-v13/*.patch) \
		scripts/v5/prepare-libvmm.sh scripts/x2/prepare-libvmm.sh
	LIBVMM_SKIP='$(X2_LSKIP)' scripts/x2/prepare-libvmm.sh $(X2_LIBVMM)
	@touch $@

$(X2_IMG): $(X2_SDK)/.ok-$(X2_CONFIG) $(X2_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard x2/*.c x2/*.py x2/*.mk x2/guest/*.c) v0/guest/net_client_init FORCE
	@mkdir -p $(X2_SYS) $(X2_OUT)
	$(MAKE) -s -C $(X2_SYS) -f $(ROOT)/x2/x2.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X2_SDK) MICROKIT_BOARD=$(X2_BOARD) MICROKIT_CONFIG=$(X2_CONFIG) BUILD_DIR=$(X2_SYS) \
		LIBVMM=$(X2_LIBVMM) SDDF=$(X2_LIBVMM)/dep/sddf X2_SRC=$(ROOT)/x2 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		X2_VCPUS=$(X2_VCPUS) X2_ONLINE=$(X2_ONLINE) X2_TICK_MIN_US=$(X2_TICK_MIN_US) X2_VCPU_CPUS=$(X2_VCPU_CPUS) \
		X2_VCPU0_CPU=$(X2_VCPU0_CPU) X2_VMM_CPU=$(X2_VMM_CPU) X2_DRIVERS_CPU=$(X2_DRIVERS_CPU) "X2_CFLAGS=$(X2_CFLAGS)" > $(X2_SYS)/build.log 2>&1 || { grep -E 'error|Error|ERROR|panicked' $(X2_SYS)/build.log | head -40; exit 1; }
	cp $(X2_SYS)/loader.img $@
	cp $(X2_SDK)/board/$(X2_BOARD)/$(X2_CONFIG)/elf/sel4_32.elf $(X2_OUT)/sel4_32$(X2_SFX)$(X2_NSFX).elf
	cp $(X2_SYS)/report.txt $(X2_OUT)/report-$(X2_NAME)$(X2_VSFX)$(X2_SFX).txt
	@ls -la $@

x2-run:
	@test -f $(X2_IMG) || { echo "no $(X2_IMG): run 'make x2-$(X2_NAME)' first"; exit 1; }
	@rm -f $(X2_DISK) && $(SDDF)/tools/mkvirtdisk $(X2_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x2/steps.py --name $(X2_NAME) --vcpus $(X2_VCPUS) --config $(X2_CONFIG) -o $(X2_RUN).steps.json
	$(if $(filter 1,$(X2_QEMU_MC)),PATH=$(ROOT)/build/qemu-mc/install/bin:$$PATH) \
	python3 -I scripts/v5/run_amd.py --img $(X2_IMG) --kernel $(X2_OUT)/sel4_32$(X2_SFX)$(X2_NSFX).elf --cpu '$(X2_CPU)' \
		$(if $(X2_TCG_THREAD),--tcg-thread $(X2_TCG_THREAD)) \
		--steps $(X2_RUN).steps.json --timeout $(X2_TIMEOUT) --http \
		--log $(X2_RUN).log --result $(X2_RUN).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(X2_DISK)@@1M ::/x2.txt | grep -q "UNO_X2_DISK_2_$$TOKEN"' \
		-- $(if $(filter-out 1,$(X2_NODES)),-smp $(X2_NODES)) $(X2_QEMU_EXTRA) $(X2_QEMU_DEV)
	@grep -a -E 'X2 MARK|X2PLUG|X2UNPLUG|X2CYCLE|X2 CTL' $(X2_RUN).log || true

x2-shell:
	@test -f $(X2_IMG) || { echo "no $(X2_IMG): run 'make x2-$(X2_NAME)' first"; exit 1; }
	@test -f $(X2_DISK) || $(SDDF)/tools/mkvirtdisk $(X2_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	qemu-system-x86_64 -machine pc -accel tcg -cpu '$(X2_CPU)' -m size=2G -nographic -serial mon:stdio -vga none \
		-kernel $(X2_OUT)/sel4_32$(X2_SFX).elf -initrd $(X2_IMG) $(X2_QEMU_DEV)

# The common x86 code of libvmm with x2/patches on the Intel VMX backend (one VCPU): the X1
# system and VMM (x1/, unchanged) with libvmm = the V5a tree + x1/patches + x2/patches and the
# X1 SDK. Needs what x1-intel needs (nested KVM on an Intel host; not hardware).
#   make x2-vmx        -> out/x2/loader-vmx.img          make x2-vmx-run   the x1-intel-run checks
X2_VMX_LIBVMM := $(X2_BUILD)/libvmm-vmx
X2_VMX_SYS    := $(X2_BUILD)/sys-vmx-$(X1_CONFIG)$(X1_DLSFX)
X2_VMX_IMG    := $(X2_OUT)/loader-vmx$(X1_SFX).img
X2_VMX_DISK   := $(X2_OUT)/blk_storage_vmx
.PHONY: x2-vmx x2-vmx-run x2-check
x2-vmx: $(X2_VMX_IMG)

$(X2_VMX_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch \
		x2/patches/libvmm/*.patch x2/patches/libvmm-vmx/*.patch) scripts/v5/prepare-libvmm.sh scripts/x2/prepare-libvmm.sh
	X2_WITH_X1=1 scripts/x2/prepare-libvmm.sh $(X2_VMX_LIBVMM)
	@touch $@

$(X2_VMX_IMG): $(X1_KERNEL) $(X2_VMX_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard x1/*.c x1/*.py x1/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(X2_VMX_SYS) $(X2_OUT)
	@[ ! $(X1_KERNEL) -nt $(X2_VMX_SYS)/loader.img ] || rm -f $(X2_VMX_SYS)/loader.img  # relink with a rebuilt kernel
	$(MAKE) -s -C $(X2_VMX_SYS) -f $(ROOT)/x1/x1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X1_SDK) MICROKIT_BOARD=$(X1_BOARD) MICROKIT_CONFIG=$(X1_CONFIG) BUILD_DIR=$(X2_VMX_SYS) \
		LIBVMM=$(X2_VMX_LIBVMM) SDDF=$(X2_VMX_LIBVMM)/dep/sddf X1_SRC=$(ROOT)/x1 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"X1_CFLAGS=$(X1_CFLAGS)" > $(X2_VMX_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(X2_VMX_SYS)/build.log | head -40; exit 1; }
	cp $(X2_VMX_SYS)/loader.img $@
	@ls -la $@

x2-vmx-run:
	@test -f $(X2_VMX_IMG) || { echo "no $(X2_VMX_IMG): run 'make x2-vmx' first"; exit 1; }
	@rm -f $(X2_VMX_DISK) && $(SDDF)/tools/mkvirtdisk $(X2_VMX_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x1/run_x86.py --img $(X2_VMX_IMG) --kernel $(X1_KERNEL) \
		--accel $(X1_ACCEL) --cpu '$(X1_CPU)' --mem $(X1_MEM) \
		--steps scripts/x1/steps/intel$(X1_SFX).json --timeout $(X1_TIMEOUT) --http \
		--log $(X2_OUT)/run-vmx$(X1_SFX).log --result $(X2_OUT)/run-vmx$(X1_SFX).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(X2_VMX_DISK)@@1M ::/x1.txt | grep -q "UNO_X1_DISK_2_$$TOKEN"' \
		-- -drive file=$(X2_VMX_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
		-device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0

# X2 on Intel VT-x: a Linux guest with several VCPUs (docs/X2_VMX_SMP_REPORT.md). The X1 kernel
# (build/x1/sdk, our VT-x kernel) + the X2 Microkit tool (build/x2/sdk-vmx) + libvmm =
# build/x2/libvmm-vmx (V5a + x1/patches + x2/patches + x2/patches/libvmm-vmx) + the X2 VMM and
# system. QEMU+KVM with nested VT-x on the Intel reference machine: nested, NOT hardware.
#   make x2-vmx-smp            guest with 4 VCPUs, all online -> out/x2/loader-vmx-smp.img
#   make x2-vmx-smp-run        the x2-smp-run checks (nproc, disk, net, load on every CPU, timer and IPIs)
#   make x2-vmx-hotplug        8 possible, 2 online at boot -> out/x2/loader-vmx-hotplug.img
#   make x2-vmx-hotplug-run    the x2-hotplug-run checks (VCPUs switched on and off at run time)
#   X2_VCPUS / X2_ONLINE       as for x2-smp; X1_CONFIG=release for the release kernel
#   X2V_NODES=N                seL4 kernel with N host cores (SMP; QEMU -smp N), VCPU threads 1.. on
#                              cores 1..N-1 round robin (X2V_VCPU_CPUS overrides); default 1
#   X2V_TICK_MIN_US            emulation aid of x2 (local APIC timers not faster than this); default 0
#   X2V_PAUSE_YIELD=1          PAUSE exits and the VCPU thread yields (default: 1 when the VCPU threads
#                              share host cores, X2V_NODES < X2_VCPUS)
#   X2V_HLT_EXIT=0             the guest's HLT stays in the guest, no timer driver calls (default 1: HLT
#                              exits, a halted VCPU's timeouts go to the sDDF timer driver, also from VCPU
#                              threads on other cores than the driver - kernel-patches/svm/0013,
#                              docs/SMP_MULTICORE_REPORT.md; before it that hung the system)
#   X2V_KSKIP='svm/0013 …'     kernel without these patches (mutant; own kernel, SDK and image: -nosvm0013)
#   X2V_KDIAG=1                debug kernel + scripts/mc/diag-schedule.patch (prints a thread moved to
#                              another core while it runs; docs/SMP_MULTICORE_REPORT.md)
X2V_NODES    ?= 1
X2V_KSKIP    ?=
X2V_KDIAG    ?= 0
X2V_KSFX     := $(foreach k,$(X2V_KSKIP),-no$(subst /,,$(k)))$(if $(filter 1,$(X2V_KDIAG)),-kdiag)
X2V_NSFX     := $(if $(and $(filter 1,$(X2V_NODES)),$(if $(X2V_KSFX),,1)),,-n$(X2V_NODES)$(X2V_KSFX))
X2V_X1BUILD  := $(if $(X2V_NSFX),$(X2_BUILD)/x1$(X2V_NSFX),$(X1_BUILD))
X2V_KERNEL   := $(X2V_X1BUILD)/sdk/board/$(X1_BOARD)/$(X1_CONFIG)/elf/sel4_32.elf
X2V_SDK      := $(X2_BUILD)/sdk-vmx$(X2V_NSFX)
X2V_BOARD    := x86_64_generic_vtx
X2V_VCPU_CPUS ?= $(if $(filter 1,$(X2V_NODES)),,$(shell seq -s, 1 $$(($(X2V_NODES) - 1))))
X2V_SYS      := $(X2_BUILD)/sys-vmx-$(X2_NAME)$(X2_VSFX)$(X2V_NSFX)-$(X1_CONFIG)$(X1_DLSFX)
X2V_TAG      := vmx-$(X2_NAME)$(X2_VSFX)$(X2V_NSFX)$(X1_SFX)
X2V_IMG      := $(X2_OUT)/loader-$(X2V_TAG).img
X2V_RUN      := $(X2_OUT)/run-$(X2V_TAG)
X2V_DISK     := $(X2_OUT)/blk_storage_$(X2V_TAG)
X2V_TIMEOUT  ?= 600
X2V_CFLAGS   ?=
X2V_TICK_MIN_US ?= 0
X2V_PAUSE_YIELD ?= $(shell [ $(X2V_NODES) -lt $(X2_VCPUS) ] && echo 1 || echo 0)
X2V_HLT_EXIT ?= 1
.PHONY: x2-vmx-smp x2-vmx-smp-run x2-vmx-hotplug x2-vmx-hotplug-run x2-vmx-image x2-vmx-image-run

x2-vmx-smp x2-vmx-hotplug: x2-vmx-%:
	@$(MAKE) --no-print-directory x2-vmx-image X2_NAME=$*
x2-vmx-smp-run x2-vmx-hotplug-run: x2-vmx-%-run:
	@$(MAKE) --no-print-directory x2-vmx-image-run X2_NAME=$*

x2-vmx-image: $(X2V_IMG)

# the SMP kernel for X2V_NODES > 1 (and kernel variants, X2V_KSKIP / X2V_KDIAG): the X1 SDK recipe in
# its own directory x1-n<nodes>[-no<patch>…][-kdiag]
$(X2_BUILD)/x1-n%/.kernel-deadline-$(X1_DEADLINE):
	@mkdir -p $(@D) && rm -f $(@D)/.kernel-deadline-* && touch $@

$(X2_BUILD)/x1-n%/sdk/board/$(X1_BOARD)/$(X1_CONFIG)/elf/sel4_32.elf: $(wildcard kernel-patches/svm/*.patch kernel-patches/vtx/*.patch) \
		scripts/x1/make-sdk.sh scripts/svm/prepare-src.sh scripts/mc/diag-schedule.patch $(X2_BUILD)/x1-n%/.kernel-deadline-$(X1_DEADLINE)
	X1_DEADLINE=$(X1_DEADLINE) X1_BUILD=$(X2_BUILD)/x1-n$* X1_KOPTS='-DKernelMaxNumNodes=$(firstword $(subst -, ,$*)) -DKernelNumDomains=1' JOBS=$(JOBS) \
		KPATCH_SKIP='$(X2V_KSKIP)' X1_KPATCH_EXTRA='$(if $(filter 1,$(X2V_KDIAG)),$(ROOT)/scripts/mc/diag-schedule.patch)' \
		scripts/x1/make-sdk.sh $(X1_CONFIG)

$(X2V_SDK)/.ok-$(X1_CONFIG): $(X2V_KERNEL) $(wildcard x2/patches/microkit/*.patch) scripts/x2/make-sdk.sh
	X2_BOARD=$(X2V_BOARD) X2_BOARD_SRC=$(X2V_X1BUILD)/sdk X2_SDK_DIR=$(X2V_SDK) JOBS=$(JOBS) scripts/x2/make-sdk.sh $(X1_CONFIG)
	@touch $@

$(X2V_IMG): $(X2V_SDK)/.ok-$(X1_CONFIG) $(X2_VMX_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard x2/*.c x2/*.py x2/*.mk x2/guest/*.c) v0/guest/net_client_init FORCE
	@mkdir -p $(X2V_SYS) $(X2_OUT)
	$(MAKE) -s -C $(X2V_SYS) -f $(ROOT)/x2/x2.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X2V_SDK) MICROKIT_BOARD=$(X2V_BOARD) MICROKIT_CONFIG=$(X1_CONFIG) BUILD_DIR=$(X2V_SYS) \
		LIBVMM=$(X2_VMX_LIBVMM) SDDF=$(X2_VMX_LIBVMM)/dep/sddf X2_SRC=$(ROOT)/x2 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		X2_VCPUS=$(X2_VCPUS) X2_ONLINE=$(X2_ONLINE) X2_TICK_MIN_US=$(X2V_TICK_MIN_US) X2_VCPU_CPUS=$(X2V_VCPU_CPUS) \
		"X2_CFLAGS=$(X2V_CFLAGS) $(if $(filter 1,$(X1_DEADLINE)),-DLIBVMM_VMX_DEADLINE) $(if $(filter 1,$(X2V_PAUSE_YIELD)),-DX2_PAUSE_YIELD) $(if $(filter 0,$(X2V_HLT_EXIT)),-DX2_NO_HLT_EXIT)" > $(X2V_SYS)/build.log 2>&1 || { grep -E 'error|Error|ERROR|panicked' $(X2V_SYS)/build.log | head -40; exit 1; }
	cp $(X2V_SYS)/loader.img $@
	cp $(X2V_KERNEL) $(X2_OUT)/sel4_32-$(X2V_TAG).elf
	cp $(X2V_SYS)/report.txt $(X2_OUT)/report-$(X2V_TAG).txt
	@ls -la $@

x2-vmx-image-run:
	@test -f $(X2V_IMG) || { echo "no $(X2V_IMG): run 'make x2-vmx-$(X2_NAME)' first"; exit 1; }
	@rm -f $(X2V_DISK) && $(SDDF)/tools/mkvirtdisk $(X2V_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x2/steps.py --name $(X2_NAME) --vcpus $(X2_VCPUS) --config $(X1_CONFIG) --backend vmx \
		-o $(X2V_RUN).steps.json
	python3 -I scripts/x1/run_x86.py --img $(X2V_IMG) --kernel $(X2_OUT)/sel4_32-$(X2V_TAG).elf \
		--accel $(X1_ACCEL) --cpu '$(X1_CPU)' --smp $(X2V_NODES) --mem $(X1_MEM) \
		--steps $(X2V_RUN).steps.json --timeout $(X2V_TIMEOUT) --http \
		--log $(X2V_RUN).log --result $(X2V_RUN).json \
		--post-cmd 'MTOOLS_SKIP_CHECK=1 mtype -i $(X2V_DISK)@@1M ::/x2.txt | grep -q "UNO_X2_DISK_2_$$TOKEN"' \
		-- -drive file=$(X2V_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
		-device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0
	@grep -a -E 'X2 MARK|X2PLUG|X2UNPLUG|X2CYCLE|X2 CTL' $(X2V_RUN).log || true

x2-check:
	@MAKE='$(MAKE) JOBS=$(JOBS)' sh scripts/x2/check.sh

.PHONY: x2-deadline-measure
x2-deadline-measure:
	JOBS=$(JOBS) scripts/x2/deadline-measure.sh $(BUILD)/x2dlm

x2-clean:
	rm -rf $(X2_BUILD) $(X2_OUT)

# ---- HW: variants for a bare-metal server and their rehearsal in QEMU ---------------------------
# A variant is a directory build/hw/stage/<variant>/ (kernel, boot module, variant.conf) that the
# operator later copies to /boot/uno-vmm/ on the server (as root; hw/43_uno_vmm is its GRUB entry).
# The rehearsal boots the same directory in QEMU+KVM the way the server boots it: OVMF -> GRUB ->
# the menu entry generated by hw/43_uno_vmm -> seL4, and reads the result from screenshots.
# Nested KVM, NOT hardware. Nothing here needs root or touches /boot.
#   make x1-hw                    "X1 without host devices" (x1/hw): X1HW_RUNS Linux guests one after
#                                 another, no sDDF driver, no host interrupt, output on the screen;
#                                 variant directory x1 (x1-debug with X1HW_CONFIG=debug)
#   make hw-rehearsal-x1          boot it, expect "X1 HW PASS n/n" on the screen; out/hw/x1-screen*.png
#   make g1-hw [G1_NODES=10]      bench + its variant directory g1-<variant>
#   make hw-rehearsal-g1          boot it, expect "G1 HW DONE" on the screen; out/hw/g1-*-screen*.png
#   make hw-rehearsal-g1-iommu    the same on QEMU q35 with an emulated Intel IOMMU (DMAR table present)
#   make hw-check                 shell syntax of hw/* and a test of the GRUB generator
#                                 on temporary trees (no root)
#   HW_AUTORESET_S=n              x1-hw, g1-hw: the image resets the machine n seconds after its
#                                 result (0, the default: it stays there); the rehearsal then
#                                 expects QEMU to end by itself
#   X1HW_FB_PADDR=0x...           physical address of the framebuffer built into x1-hw (default: the
#                                 server's 0xfa000000; the rehearsal's QEMU is set up to match)
HW_BUILD     := $(BUILD)/hw
HW_STAGE     := $(HW_BUILD)/stage
HW_OUT       := $(ROOT)/out/hw
HW_VIDEO     ?= 1024x768x32
HW_TIMEOUT   ?= 300
HW_QEMU      ?=
HW_AUTORESET_S ?= 0
X1HW_CONFIG  ?= release
X1HW_RUNS    ?= 10
X1HW_FB_PADDR ?= 0xfa000000
X1HW_CFLAGS  ?=
# the hardware VMM (x1/hw) still writes the VMX-preemption timer itself by default: its kernel without
# KernelX86VTXDeadline. X1HW_DEADLINE=1: kernel with it and the VMM with -DLIBVMM_VMX_DEADLINE (guest
# deadlines ride on VMEnter, docs/VMX_DEADLINE_REPORT.md); variants and build directories get "-dl"
# (x1-dl, x1dbg-dl, x1smp4-dl), "DL" in the title row of the screen. Hardware batch 2: docs/HW_BATCH_2.md
X1HW_DEADLINE ?= 0
X1HW_DLSFX   := $(if $(filter 1,$(X1HW_DEADLINE)),-dl)
X1HW_DLCFLAGS := $(if $(filter 1,$(X1HW_DEADLINE)),-DLIBVMM_VMX_DEADLINE)
X1HW_DLNOTE  := $(if $(filter 1,$(X1HW_DEADLINE)),with KernelX86VTXDeadline (guest deadlines on VMEnter),without KernelX86VTXDeadline (the VMM writes the VMX-preemption timer))
X1HW_VAR     := x1$(if $(filter release,$(X1HW_CONFIG)),,-$(X1HW_CONFIG))$(X1HW_DLSFX)
X1HW_SYS     := $(X1_BUILD)/hw-sys-$(X1HW_CONFIG)$(X1HW_DLSFX)
X1HW_BOARD   := $(X1_SDK)/board/$(X1_BOARD)/$(X1HW_CONFIG)
X1HW_TIMEOUT ?= 600
X1HW_PAGES   ?=

.PHONY: x1-sdk x1-hw hw-rehearsal-x1 g1-hw hw-rehearsal-g1 hw-rehearsal-g1-iommu hw-check hw-clean

x1-sdk: $(X1_KERNEL) $(X1_LIBVMM)/.patched

x1-hw:
	$(MAKE) --no-print-directory x1-sdk X1_CONFIG=$(X1HW_CONFIG) X1_DEADLINE=$(X1HW_DEADLINE)
	@mkdir -p $(X1HW_SYS)
	$(MAKE) -s -C $(X1HW_SYS) -f $(ROOT)/x1/hw/x1hw.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X1_SDK) MICROKIT_BOARD=$(X1_BOARD) MICROKIT_CONFIG=$(X1HW_CONFIG) BUILD_DIR=$(X1HW_SYS) \
		LIBVMM=$(X1_LIBVMM) SDDF=$(X1_LIBVMM)/dep/sddf X1HW_SRC=$(ROOT)/x1/hw FB_SRC=$(ROOT)/fb \
		LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) PYTHON=$(PYTHON_VENV) X1HW_RUNS=$(X1HW_RUNS) \
		X1HW_FB_PADDR=$(X1HW_FB_PADDR) HW_AUTORESET_S=$(HW_AUTORESET_S) "X1HW_CFLAGS=$(X1HW_CFLAGS) $(X1HW_DLCFLAGS)" > $(X1HW_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(X1HW_SYS)/build.log | head -40; exit 1; }
	python3 -I scripts/hw/check_system.py --system $(X1HW_SYS)/x1hw.system --fb-paddr $(X1HW_FB_PADDR) \
		--kernel-config $(X1HW_BOARD)/include/kernel/gen_config.h
	hw/mkvariant.sh $(X1HW_VAR) $(X1HW_BOARD)/elf/sel4_32.elf $(X1HW_SYS)/loader.img $(HW_STAGE) --video $(HW_VIDEO) \
		--autoreset $(HW_AUTORESET_S) \
		--note "X1 without host devices (x1/hw): $(X1HW_RUNS) Linux guests in a row, kernel $(X1HW_CONFIG) $(X1HW_DLNOTE), framebuffer at $(X1HW_FB_PADDR); result: 'X1 HW PASS $(X1HW_RUNS)/$(X1HW_RUNS)' in large characters"

hw-rehearsal-x1:
	@test -d $(HW_STAGE)/$(X1HW_VAR) || { echo "no $(HW_STAGE)/$(X1HW_VAR): run 'make x1-hw' first"; exit 1; }
	python3 -I scripts/hw/rehearse.py --variant-dir $(HW_STAGE)/$(X1HW_VAR) --work $(HW_BUILD)/rehearsal/$(X1HW_VAR) \
		--out $(HW_OUT) --expect 'X1 HW PASS $(X1HW_RUNS)/$(X1HW_RUNS)' --fail 'X1 HW FAIL|REHEARSAL: the fallback' \
		$(if $(X1HW_PAGES),--pages '$(X1HW_PAGES)') \
		--timeout $(X1HW_TIMEOUT) $(if $(HW_QEMU),--extra '$(HW_QEMU)')

# Diagnostic variants of x1-hw for a guest that hangs on the server (x1/hw/x1dbg.h, docs/X1_G1_HW.md):
# one guest, the whole guest boot log, a status panel of the VMM in the lower part of the screen,
# timeout 180 s after which the guest keeps running and the panel keeps turning its pages. The
# guest is not stopped at its verdict either: the rehearsal waits for PASS and then for every page
# of the panel (saved as out/hw/x1dbg-screen-p<k>.png/.txt and printed).
#   make x1-hwdbg / hw-rehearsal-x1dbg    variant x1dbg: nothing changed for the guest but its command line
#   make x1-hwtry / hw-rehearsal-x1try    variant x1try: x1dbg + the switches in X1TRY_CFLAGS
X1DBG_CFLAGS ?= -DX1HW_DEBUG=1 -DX1HW_RUN_TIMEOUT_S=180
X1TRY_CFLAGS ?= -DX1HW_TRY_HLT_EXIT=1 -DX1HW_TRY_CPUID_PLAIN=1
X1DBG_TIMEOUT ?= 240
X1DBG_PAGES ?= DBG (\d+)/(\d+)

.PHONY: x1-hwdbg hw-rehearsal-x1dbg x1-hwtry hw-rehearsal-x1try

x1-hwdbg:
	$(MAKE) --no-print-directory x1-hw X1HW_RUNS=1 X1HW_VAR=x1dbg$(X1HW_DLSFX) X1HW_SYS=$(X1_BUILD)/hw-sys-dbg-$(X1HW_CONFIG)$(X1HW_DLSFX) \
		"X1HW_CFLAGS=$(X1DBG_CFLAGS)"

hw-rehearsal-x1dbg:
	$(MAKE) --no-print-directory hw-rehearsal-x1 X1HW_RUNS=1 X1HW_VAR=x1dbg$(X1HW_DLSFX) X1HW_TIMEOUT=$(X1DBG_TIMEOUT) "X1HW_PAGES=$(X1DBG_PAGES)"

x1-hwtry:
	$(MAKE) --no-print-directory x1-hw X1HW_RUNS=1 X1HW_VAR=x1try X1HW_SYS=$(X1_BUILD)/hw-sys-try-$(X1HW_CONFIG) \
		"X1HW_CFLAGS=$(X1DBG_CFLAGS) $(X1TRY_CFLAGS)"

hw-rehearsal-x1try:
	$(MAKE) --no-print-directory hw-rehearsal-x1 X1HW_RUNS=1 X1HW_VAR=x1try X1HW_TIMEOUT=$(X1DBG_TIMEOUT) "X1HW_PAGES=$(X1DBG_PAGES)"

# X1 for hardware with several VCPUs per guest (uno-vmm X2 on VT-x, docs/X2_VMX_SMP_REPORT.md): the
# same image and screen as x1-hw, every guest with X1HWS_VCPUS VCPUs, VCPU v on host core v + 1 of
# a kernel with X1HWS_NODES cores (SMP, one big lock), X1HWS_RUNS guests in a row; libvmm and the
# Microkit tool of X2 (build/x2/libvmm-vmx, build/x2/sdk-vmx-n<nodes>). The guest's self-test adds:
# all CPUs up, a load with checksums on every CPU, timer and IPI interrupts on every CPU.
#   make x1-hw-smp                variant x1smp4 (x1smp4-debug with X1HW_CONFIG=debug)
#   make hw-rehearsal-x1smp       boot it (QEMU -smp X1HWS_NODES), expect "X1 HW PASS n/n"
X1HWS_VCPUS  ?= 4
X1HWS_NODES  ?= $(shell echo $$(( $(X1HWS_VCPUS) + 1 )))
X1HWS_RUNS   ?= 10
X1HWS_CPUS   := $(shell seq -s, 1 $(X1HWS_VCPUS))
X1HWS_VAR    := x1smp$(X1HWS_VCPUS)$(if $(filter release,$(X1HW_CONFIG)),,-$(X1HW_CONFIG))$(X1HW_DLSFX)
# its kernel: KernelX86VTXDeadline unless X1HW_DEADLINE=0 is given (the X2 SDK default, as before); the
# VMM writes the VMX-preemption timer itself unless X1HW_DEADLINE=1 (-DLIBVMM_VMX_DEADLINE, variant -dl)
X1HWS_KDL    := $(if $(filter command line,$(origin X1HW_DEADLINE)),$(X1HW_DEADLINE),1)
X1HWS_SDK    := $(X2_BUILD)/sdk-vmx-n$(X1HWS_NODES)
X1HWS_BOARD  := $(X1HWS_SDK)/board/$(X1_BOARD)/$(X1HW_CONFIG)
X1HWS_SYS    := $(X2_BUILD)/hw-sys-smp$(X1HWS_VCPUS)-$(X1HW_CONFIG)$(X1HW_DLSFX)
.PHONY: x1-hw-smp hw-rehearsal-x1smp
x1-hw-smp: $(X2_VMX_LIBVMM)/.patched
	$(MAKE) --no-print-directory $(X1HWS_SDK)/.ok-$(X1HW_CONFIG) X2V_NODES=$(X1HWS_NODES) X1_CONFIG=$(X1HW_CONFIG) X1_DEADLINE=$(X1HWS_KDL)
	@mkdir -p $(X1HWS_SYS)
	$(MAKE) -s -C $(X1HWS_SYS) -f $(ROOT)/x1/hw/x1hw.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X1HWS_SDK) MICROKIT_BOARD=$(X1_BOARD) MICROKIT_CONFIG=$(X1HW_CONFIG) BUILD_DIR=$(X1HWS_SYS) \
		LIBVMM=$(X2_VMX_LIBVMM) SDDF=$(X2_VMX_LIBVMM)/dep/sddf X1HW_SRC=$(ROOT)/x1/hw FB_SRC=$(ROOT)/fb \
		LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) PYTHON=$(PYTHON_VENV) X1HW_RUNS=$(X1HWS_RUNS) \
		X1HW_VCPUS=$(X1HWS_VCPUS) X1HW_VCPU_CPUS=$(X1HWS_CPUS) \
		X1HW_FB_PADDR=$(X1HW_FB_PADDR) HW_AUTORESET_S=$(HW_AUTORESET_S) "X1HW_CFLAGS=$(X1HW_CFLAGS) $(X1HW_DLCFLAGS)" > $(X1HWS_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(X1HWS_SYS)/build.log | head -40; exit 1; }
	python3 -I scripts/hw/check_system.py --system $(X1HWS_SYS)/x1hw.system --fb-paddr $(X1HW_FB_PADDR) \
		--kernel-config $(X1HWS_BOARD)/include/kernel/gen_config.h
	hw/mkvariant.sh $(X1HWS_VAR) $(X1HWS_BOARD)/elf/sel4_32.elf $(X1HWS_SYS)/loader.img $(HW_STAGE) --video $(HW_VIDEO) \
		--autoreset $(HW_AUTORESET_S) \
		--note "X1 with $(X1HWS_VCPUS) VCPUs per guest (x1/hw, X2 on VT-x): $(X1HWS_RUNS) Linux guests in a row, VCPUs on cores $(X1HWS_CPUS) of $(X1HWS_NODES), kernel $(X1HW_CONFIG) $(if $(filter 1,$(X1HWS_KDL)),with,without) KernelX86VTXDeadline, VMM $(if $(X1HW_DLCFLAGS),with guest deadlines on VMEnter,writes the VMX-preemption timer), framebuffer at $(X1HW_FB_PADDR); result: 'X1 HW PASS $(X1HWS_RUNS)/$(X1HWS_RUNS)' in large characters"

hw-rehearsal-x1smp:
	@test -d $(HW_STAGE)/$(X1HWS_VAR) || { echo "no $(HW_STAGE)/$(X1HWS_VAR): run 'make x1-hw-smp' first"; exit 1; }
	python3 -I scripts/hw/rehearse.py --variant-dir $(HW_STAGE)/$(X1HWS_VAR) --work $(HW_BUILD)/rehearsal/$(X1HWS_VAR) \
		--out $(HW_OUT) --expect 'X1 HW PASS $(X1HWS_RUNS)/$(X1HWS_RUNS)' --fail 'X1 HW FAIL|REHEARSAL: the fallback' \
		--smp $(X1HWS_NODES) --timeout $(X1HW_TIMEOUT) $(if $(HW_QEMU),--extra '$(HW_QEMU)')

g1-hw: G1_CFLAGS += -DHW_AUTORESET_S=$(HW_AUTORESET_S)
g1-hw: g1-bench
	python3 -I scripts/hw/check_system.py --root-task-sources g1/bench.c fb/fbcon.c \
		--kernel-config $(G1_BUILD)/kernel-$(G1_VAR)/install/libsel4/include/kernel/gen_config.h
	hw/mkvariant.sh g1-$(G1_VAR) $(G1_KERNEL) $(G1_IMG) $(HW_STAGE) --video $(HW_VIDEO) \
		--autoreset $(HW_AUTORESET_S) \
		--note "G1 microbenchmarks (g1/bench.c), kernel $(G1_VAR); result: pages ending in 'G1 HW DONE page k/N'"

hw-rehearsal-g1:
	@test -d $(HW_STAGE)/g1-$(G1_VAR) || { echo "no $(HW_STAGE)/g1-$(G1_VAR): run 'make g1-hw' first"; exit 1; }
	python3 -I scripts/hw/rehearse.py --variant-dir $(HW_STAGE)/g1-$(G1_VAR) --work $(HW_BUILD)/rehearsal/g1-$(G1_VAR) \
		--out $(HW_OUT) --expect 'G1 HW DONE' --fail 'G1 FATAL|G1 unexpected exit|REHEARSAL: the fallback' \
		--pages 'G1 HW DONE *page (\d+)/(\d+)' \
		--smp $(G1_NODES) --timeout $(HW_TIMEOUT) $(if $(HW_QEMU),--extra '$(HW_QEMU)')

# The same G1 variant on QEMU's q35 machine with an emulated Intel IOMMU: ACPI then has a DMAR
# table, as on the server, and the kernel (KernelIOMMU=ON) takes its "IOMMU found" path. OVMF puts
# the framebuffer elsewhere on q35; the bench reads the address from bootinfo. Screenshots go to
# out/hw/iommu/ so that they do not replace the ones of hw-rehearsal-g1.
# HW_IOMMU_OPTS=,intremap=on: the model with interrupt remapping, for a G1 kernel with KernelVTDIntRemap
# (make g1-hw G1_KOPTS=-DKernelVTDIntRemap=ON: self-check IR on page 1; docs/HW_BATCH_2.md)
HW_IOMMU_OPTS ?=
hw-rehearsal-g1-iommu:
	@test -d $(HW_STAGE)/g1-$(G1_VAR) || { echo "no $(HW_STAGE)/g1-$(G1_VAR): run 'make g1-hw' first"; exit 1; }
	python3 -I scripts/hw/rehearse.py --variant-dir $(HW_STAGE)/g1-$(G1_VAR) --work $(HW_BUILD)/rehearsal/g1-$(G1_VAR)-iommu \
		--out $(HW_OUT)/iommu --expect 'G1 HW DONE' --fail 'G1 FATAL|G1 unexpected exit|REHEARSAL: the fallback' \
		--pages 'G1 HW DONE *page (\d+)/(\d+)' \
		--smp $(G1_NODES) --timeout $(HW_TIMEOUT) --machine q35,kernel-irqchip=split --mem 2G --no-fb-shim \
		--extra '-device intel-iommu$(HW_IOMMU_OPTS) $(HW_QEMU)'

hw-check:
	sh -n hw/43_uno_vmm && sh -n hw/mkvariant.sh && sh -n x1/hw/guest_selftest && sh -n scripts/hw/test-grub-gen.sh
	@if command -v shellcheck >/dev/null; then shellcheck hw/43_uno_vmm hw/mkvariant.sh x1/hw/guest_selftest \
		scripts/hw/test-grub-gen.sh; \
		else echo "[hw-check] shellcheck not installed: syntax check only"; fi
	scripts/hw/test-grub-gen.sh

hw-clean:
	rm -rf $(HW_BUILD) $(HW_OUT)

# ---- M1 backend: the VM manager on seL4 (docs/M1_BACKEND_DESIGN.md, docs/M1_REPORT.md) ----------------
# A Microkit system on our SVM kernel where the VM manager (Rust, manager/sel4) creates and destroys
# cells at run time from untyped memory, an ASID pool and SchedControl (Spark's cells patch of the
# Microkit tool). QEMU TCG -cpu EPYC,+svm,+npt, debug kernel (the manager reports through the seL4
# debug console). Emulator, not hardware.
#   make m1-sel4        SDK -> build/m1s/sdk (patched tool + x86 capDL initialiser, scripts/m1/make-sdk.sh),
#                       system -> out/m1s/loader.img
#   make m1-sel4-run    boot it: inventory of what the manager was given; cell tests (start/destroy, zeroing of
#                       reused memory, budget, kill and fault isolation, create/destroy cycles with a leak check
#                       by numbers); VM tests (a VMM cell with VCPU and nested page tables boots Linux to a
#                       shell, three lives in a row, two VMs at once, the VMM of one killed); PASS/FAIL
#                       then a controller PD drives the manager over uno-ctl through real shared pages:
#                       lifecycle, a crashing cell, cycles, garbage, flood, one VM
#   M1S_TESTS=7         bit mask: 1 cell tests (about a minute), 2 VM tests, 4 uno-ctl; default all (about 15 minutes)
#   M1S_CTL=300,20000,20000,1   controller: churn cycles, garbage requests, flood notifications, 1 = boot a VM
#   M1S_CTL_RATE=2000,500,8     uno-ctl rate limit of the stand: requests/s, burst, refusals in a row before the
#                       mute (the model's defaults 20000, 2000, 64 cannot be reached by a controller under emulation)
#   M1S_CHURN=1000      create/destroy cycles with one cell;  M1S_CHURN_WIDE=20x50  then 20 cycles with 50 cells at once
#                       (M1S_CHURN_WIDE=1000x50 M1S_TIMEOUT=3600: the plan's 1 000 x 50)
#   M1S_UNTYPED=29,29   size_bits of the manager's untypeds (two of 512 MiB)
#   M1S_TESTS=8         M2 alone (docs/M2_REPORT.md): the controller's SET_VCPUS script on a guest with several
#                       vCPUs; builds in the VMM image for such guests (libvmm with the X2 patch, build/x2/libvmm)
#   M1S_M2=4,100        M2: vCPUs possible of the test VM, up/down cycles
#   M1S_DEADLINE=0      the VMM cell asks the manager's timer for every guest timeout; default 1: it passes
#                       the guest's deadline with VMEnter (kernel-patches/svm/0012; needs the V5a kernel with
#                       KernelX86SVMDeadline, the default) and asks the manager only while the VCPU is halted
#   M1S_TCG=1           QEMU TCG only (dev machine, no KVM): the cell VMMs add no_timer_check to the guest's command line
#                       (two guests at once: the emulator is late with the first 8254 ticks and Linux panics
#                       "IO-APIC + timer doesn't work!"); default 0, nothing changes in an image for hardware
#   M1S_TESTS=16        B3 alone (docs/B3_REPORT.md): the controller's SET_MEM_MAX script on guests with
#                       virtio-mem; builds in the VMM image for such guests (libvmm with the D1 and B3 patches,
#                       build/b3/libvmm; the D1 guest kernel, make d1-kernel)
#   M1S_B3=0,512,2048,10  B3: 0 = the checks / 1 = timings / 2 = a large boot RAM (gap 4.3: the guest sees all of
#                       it, then resizes; scripts/m1/steps/b3_big.json, make b3-big), boot MiB, possible MiB, cycles;
#                       3 = large RAM without virtio-mem (gap 4.3, make b3-plain; M1S_TESTS=24: the SMP image too):
#                       a VM on the plain VMM with "boot" MiB, one on the SMP VMM with "possible" MiB (0: none)
#   M1S_TESTS=32        C5.1 alone (docs/C5_REPORT.md): the controller's snapshot script — a Linux guest is
#                       snapshotted, destroyed and restored into a new cell M1S_C5 times, then a damaged
#                       snapshot is refused (scripts/m1/steps/snap.json); M1S_TESTS=39: the default stand + C5
#   M1S_C5=20           C5: snapshot/destroy/restore cycles (the steps file expects 20 "continued" lines)
#   M1S_TESTS=64        2.2 (docs/UNO_CTL_DRIVER.md): the service VM (svm/) is the uno-ctl client instead of the
#                       controller: its Linux drives the manager through /dev/uno-ctl (HELLO, STATS, a test
#                       cell's lifecycle); the D1 guest kernel (make d1-kernel) and the module for it
#                       (scripts/svm/build-module.sh, build/svm); not with 4, 8, 16, 32, 128
#   M1S_TESTS=128       PAUSE alone (docs/PAUSE_REWIND_FIX.md): a busy Linux guest paused by TCB_Suspend and
#                       resumed M1S_PAUSE times; its VMM checks the guest's beat goes on +1 (scripts/m1/steps/pause.json)
#   M1S_PAUSE=300       PAUSE: PAUSE/RESUME cycles
#   M1S_VTX=1           gap 1.1 (docs/M1_VTX.md): the same stand on Intel VT-x, QEMU with KVM and nested VT-x
#                       (-accel kvm -cpu host,+vmx; an Intel host with nested KVM, not the dev machine): board x86_64_generic_vtx,
#                       the kernel of S2's SDK (X1 + KernelX86VTXDeadline, KernelX86VTXSnapshot, KernelX86VTXTSCScaling),
#                       the cell VMM on the V13 tree rebuilt on S2's VMX libvmm (scripts/m1/prepare-libvmm-vtx.sh,
#                       build/m1v/libvmm), guest CPU profile M1S_CPU_PROFILE (default intel-hsw-v1), build/m1v, out/m1v.
#                       Default 0: nothing changes (SVM, build/m1s). Nested virtualisation, NOT hardware.
#   make m1s-clean      remove build/m1s and out/m1s (with M1S_VTX=1: build/m1v and out/m1v)
M1S_VTX      ?= 0
m1s_vtx      := $(filter 1,$(M1S_VTX))
M1S_BUILD    := $(BUILD)/$(if $(m1s_vtx),m1v,m1s)
# gap 1.1 on hardware (make m1-hw below, docs/M1_HW.md): M1S_HW=1 builds the VT-x stand for the test server, in its own
# system directory (sys-debug-hw) and output (out/m1v-hw); the SDK, libvmm and guest kernels are the VT-x stand's
M1S_HW       ?= 0
m1s_hw       := $(filter 1,$(M1S_HW))
# v-live (docs/V_LIVE.md: make m1-hw M1HW_LIVE=1): the system that boots from the stick and leaves the disk alone — the
# manager with no tests (no service VM, no NVMe, no A/B), the usb PD (xHCI through the PCI window, CDC-ECM/RNDIS), the
# sDDF net system and Spark's broker, which draws the whole screen (the boot loader's framebuffer, a 64 MiB window).
# 1: Spark's BK_SCREEN=1 broker (QEMU 1024x768 only: a RAM page takes its VBE writes); 2: BK_SCREEN=2 (bk_fbinfo).
# Own directories (-live).
M1S_LIVE     ?= 0
m1s_live     := $(filter 1 2,$(M1S_LIVE))
m1s_live_dir  = $(if $(m1s_live),-live)
# the framebuffer of the test server (docs/HW_ACCEPT.md §2, as x1-hw) and the seconds the verdict stays on the screen
# before the image resets the machine (0: it stays until a BMC reset)
# the framebuffer of the hardware image: 'dynamic' (default since 26.11, docs/USB_BOOT.md §2) maps a 16 MiB window whose
# frames the capDL initialiser puts at the framebuffer the boot loader passed in the bootinfo (GRUB's gfxpayload, the EFI
# loader's GOP mode; manager/patches/rust-sel4/0001-capdl-fb-window.patch), geometry from the same bootinfo; a physical
# address (0xfa000000 pc with the secondary-vga shim and the test server, 0x80000000 q35) builds the fixed 1024x768 image
# of before
M1HW_FB_PADDR ?= dynamic
M1HW_AUTORESET_S ?= $(if $(filter 1 2,$(M1HW_LIVE)),0,120)
# the delay after an M1 FAIL (manager/sys/mgr_hw.c; empty: M1HW_AUTORESET_S). 0: a FAIL waits for the boot loader's
# watchdog like a hang, so on a server without a BMC a reset before the watchdog's timeout means PASS (the bench image)
M1HW_AUTORESET_FAIL_S ?=
# the chipset watchdog (docs/TCO_WATCHDOG.md): BASE:2:RCBA (ICH9 of QEMU q35: 0x660:2:0xfed1c000; C610 of
# the Intel reference machine: from its inventory) or BASE:6; empty: no watchdog. Timeouts in seconds to a reset; STOP_S > 0 is
# a test build that stops reloading after that many seconds of serving.
M1HW_TCO ?=
M1HW_TCO_BOOT_S ?= 300
M1HW_TCO_RUN_S ?= 60
M1HW_TCO_STOP_S ?= 0
# stand 32's hardware build is out/m1v-hw and sys-debug-hw; another stand's (64: make m1-hw M1HW_TESTS=64) gets
# directories of its own (out/m1v-hw64, sys-debug-hw64)
m1s_hw_dir    = $(if $(m1s_hw),-hw$(if $(filter-out 32,$(M1S_TESTS)),$(M1S_TESTS)))
# the installer's stand (M1S_TESTS with 1024, docs/INSTALLER.md) builds in directories of its own (out/m1v-inst,
# sys-debug-inst): its payload is the plain stand's image in out/m1v, which it must not overwrite
m1s_inst_dir  = $(if $(M1S_TESTS),$(if $(filter-out 0,$(shell echo $$(( $(M1S_TESTS) & 1024 )))),-inst))$(if $(filter 0,$(M1S_AB_LINK)),-nolink)
# the NVMe PCI window's stand (M1S_NVME_WINDOW=pci below, docs/PCI_WINDOW.md): out/m1v-win, sys-debug-win
M1S_NVME_WINDOW ?= fixed
m1s_win_dir   = $(if $(filter pci,$(M1S_NVME_WINDOW)),-win)
# the installer that asks (docs/INSTALLER_KEYBOARD.md): M1S_KBD=1 with M1S_TESTS 1536 and M1S_NVME_WINDOW=pci — the PD
# «kbd» (the first xHCI through the PCI window, polled) gives the manager the keys of a USB keyboard; the installer
# erases the disk only after СТЕРЕТЬ (STERET on the US layout) + Enter. Its own directories (-kbd). The hardware
# installer (M1S_HW=1 with 1024) always asks: without a keyboard PD it would erase by the stand's stub.
M1S_KBD      ?= $(if $(and $(filter 1,$(M1S_HW)),$(filter-out 0,$(shell echo $$(( $(M1S_TESTS) & 1024 ))))),1,0)
m1s_kbd      := $(filter 1,$(M1S_KBD))
m1s_kbd_dir   = $(if $(m1s_kbd),-kbd)
# the keyboard into the broker's chat (docs/KBD_CHAT.md): M1S_KEYS=1 — the PD keys (meta.py --keys): the i8042 and,
# with M1S_USBNET=1, USB keyboards in the usb PD; the run types the two visit lines through QMP send-key and checks
# KEYS|line: on the console (scripts/m1/steps/keys.json). M1S_KEYS_USB=1: QEMU's usb-kbd on the usb PD's xHCI, the
# keys go there (scripts/m1/steps/keys_usb.json) — the external keyboard, the fallback when the built-in one is not
# on an i8042. M1S_KEYS_BROKER=1: the text page to the broker too (its broker.elf must define bk_kbd_base).
M1S_KEYS     ?= 0
m1s_keys     := $(filter 1,$(M1S_KEYS))
M1S_KEYS_USB ?= 0
m1s_keys_usb := $(and $(m1s_keys),$(filter 1,$(M1S_KEYS_USB)))
M1S_KEYS_BROKER ?= 0
m1s_keys_broker := $(and $(m1s_keys),$(filter 1,$(M1S_KEYS_BROKER)))
m1s_keys_dir  = $(if $(m1s_keys),-keys$(if $(m1s_keys_broker),b))
# the laptop's own Ethernet next to the USB network (docs/V_LIVE.md §5): M1S_NIC=e1000e[,r8169] — the multiplexer PD
# netmux as the net system's driver, the usb PD and the PD nic (the PCI Ethernet drivers named) its ports (meta.py
# --nic); needs M1S_BROKER=1 over M1S_USB_WINDOW=pci. Empty (default for M1S): the usb PD is the driver as before.
# Own directories (-nic).
M1S_NIC      ?=
m1s_nic      := $(strip $(M1S_NIC))
m1s_nic_dir   = $(if $(m1s_nic),-nic)
# the stick's UNO-FILES partition (docs/V4_USB_FILES.md): M1S_FILES=<GUID> gives the usb PD the partition's unique GUID
# (meta.py --files); the same GUID goes to hw/mkvariant.sh --files-guid, so hw/mkusb.sh makes partition 2 with it. Own
# directories (-files). make m1-hw M1HW_FILES=1 generates the GUID (one per build) and passes it to both.
M1S_FILES    ?=
m1s_files    := $(strip $(M1S_FILES))
m1s_files_dir = $(if $(m1s_files),-files)
# The per-client bench's "our VM" row (docs/BENCH_PER_CLIENT.md): M1S_BENCH=N (with M1S_TESTS=64 and M1S_G41=1) - the
# plain cell VMM boots the bench guest (CELL_BENCH: the product kernel, no initrd, root = the read-only squashfs
# M1S_BENCH_SQSH on the disk window, /agent as PID 1) and the service VM runs `unoctl bench` instead of R2..R5 (svm_init,
# svm/guest/unoctl_bench.c; scripts/m1/steps/svm_bench.json). 0 (the default): nothing changes.
M1S_BENCH    ?= 0
M1S_BENCH_CONC ?= 4
M1S_BENCH_HOT ?= 10
M1S_BENCH_SECS ?= 20
M1S_BENCH_SETTLE ?= 30
M1S_BENCH_QUIET ?= 10
M1S_BENCH_SPIN ?= 200
M1S_BENCH_SQSH ?=
m1s_bench     = $(filter-out 0,$(M1S_BENCH))
m1s_bench_dir = $(if $(m1s_bench),-bench)
# M1S_FILES_BROKER=1: the UFL1 ring to Spark's broker (meta.py --files-broker; its broker.elf must define bk_files_base)
M1S_FILES_BROKER ?= 0
m1s_files_broker := $(and $(m1s_files),$(filter 1,$(M1S_FILES_BROKER)))
m1s_keys_usb_qemu = -device usb-kbd$(comma)id=kbd0$(comma)bus=xhci.0
m1s_keys_check = grep -a -E '^KEYS\|' $(M1S_OUT)/run.log | head -20;
M1S_OUT      := $(ROOT)/out/$(if $(m1s_vtx),m1v,m1s)$(m1s_hw_dir)$(m1s_inst_dir)$(m1s_win_dir)$(m1s_kbd_dir)$(m1s_live_dir)$(m1s_keys_dir)$(m1s_nic_dir)$(m1s_files_dir)$(m1s_bench_dir)
M1S_CONFIG   := debug
M1S_SDK      := $(M1S_BUILD)/sdk
M1S_SVM_BOARD := x86_64_generic_svm
M1S_BOARD    := $(if $(m1s_vtx),x86_64_generic_vtx,$(M1S_SVM_BOARD))
M1S_BDIR     := $(M1S_SDK)/board/$(M1S_BOARD)/$(M1S_CONFIG)
M1S_SYS      := $(M1S_BUILD)/sys-$(M1S_CONFIG)$(m1s_hw_dir)$(m1s_inst_dir)$(m1s_win_dir)$(m1s_kbd_dir)$(m1s_live_dir)$(m1s_keys_dir)$(m1s_nic_dir)$(m1s_files_dir)$(m1s_bench_dir)
M1S_IMG      := $(M1S_OUT)/loader.img
M1S_CPU      ?= $(if $(m1s_vtx),host$(comma)+vmx,EPYC$(comma)+svm$(comma)+npt)
# gap 1.1: QEMU's accelerator (VT-x: KVM with nested VT-x; TCG has no VMX) and the guest's CPU profile (cpuprof/profiles;
# the cell VMM refuses a profile this host does not cover: intel-hsw-v1 on the Haswell test server)
M1S_ACCEL    ?= $(if $(m1s_vtx),kvm,tcg)
M1S_CPU_PROFILE ?= $(if $(m1s_vtx),intel-hsw-v1,amd-zen4-v1)
# the kernel of the VT-x stand: S2's SDK board (make s2's, S2_DEADLINE=1: build/s2/sdk)
M1V_KSDK     := $(BUILD)/s2/sdk
M1V_LIBVMM   := $(BUILD)/m1v/libvmm
M1V_SDK      := $(BUILD)/m1v/sdk
M1S_MEM      ?= 2G
M1S_TIMEOUT  ?= 2700
M1S_TESTS    ?= 7
M1S_CTL      ?= 300,20000,20000,1
M1S_CTL_RATE ?= 2000,500,8
M1S_CHURN    ?= 1000
M1S_CHURN_WIDE ?= 20x50
M1S_UNTYPED  ?= 29,29
M1S_DEADLINE ?= 1
M1S_TCG      ?= 0
# docs/TSC_TOLERANCE.md: the manager's TSC tolerance of a RESTORE, ppm (empty: the VMM's default, 500 ppm or
# 10000 with M1S_TCG=1); test only: M1S_TSC_SKEW_PPM=N makes the cell VMM see this host's TSC N ppm faster
M1S_TSC_TOL_PPM ?=
M1S_TSC_SKEW_PPM ?=
# docs/TSC_BARE_METAL.md, a check only: M1S_TSC_HANDOVER=0 gives the cells no TSC rate (their VMMs measure their own)
M1S_TSC_HANDOVER ?=
# 1 when the skew is beyond the tolerance (the restores are refused by TSC): scripts/m1/run.py --tsc-refusal checks the
# refusal lines in place of the R5 and engine RESTOREs (their FAILs expected) and goes on past them to the engine's
# typed error, instead of timing out at the first R5 RESTORE check (M1S_TESTS=64)
m1s_tsc_tol  = $(or $(M1S_TSC_TOL_PPM),$(if $(filter 1,$(M1S_TCG)),10000,500))
M1S_TSC_REFUSAL ?= $(if $(M1S_TSC_SKEW_PPM),$(shell [ $(patsubst -%,%,$(M1S_TSC_SKEW_PPM)) -gt $(m1s_tsc_tol) ] && echo 1))
M1S_M2       ?= 4,100
# bit $(1) of M1S_TESTS set: non-empty (any combination of the bits, e.g. M1S_TESTS=39 = the default 7 + C5)
m1s_bit       = $(filter-out 0,$(shell echo $$(( $(M1S_TESTS) & $(1) ))))
M1S_HAS_M2   := $(call m1s_bit,8)
M1S_B3       ?= 0,512,2048,10
M1S_HAS_B3   := $(call m1s_bit,16)
# the B3 step file by the script's kind (first field of M1S_B3): 0 the checks, 1 timings, 2 a large boot RAM,
# 3 large RAM on the VMMs without virtio-mem
m1s_b3_steps  = $(word $(shell echo $$(( $(firstword $(subst $(comma),$(space),$(M1S_B3))) + 1 ))),b3 b3_time b3_big b3_plain)
M1S_C5       ?= 20
M1S_HAS_C5   := $(call m1s_bit,32)
# gap 5.1 (docs/SNAP_CELL_51.md §3.1): since step 3 every RESTORE{lazy} defers the VM's RAM, there is no node switch.
# M1S_LAZY is the service VM's R5 client only: 1 (default) = its RESTOREs carry LAZY, like the engine's; 0 = they
# do not (the eager path, byte for byte as before 5.1)
M1S_LAZY     ?= 1
# gap 5.1 step 5, test only: M1S_FORK_MUTANT=1 builds a manager that leaves the chunks a FORK shares writable for
# both VMs (no copy on write): the C5 fork scenario must FAIL (docs/SNAP_CELL_51.md "Step 5")
M1S_FORK_MUTANT ?= 0
M1S_HAS_SVM  := $(call m1s_bit,64)
SVM_KMOD     := $(BUILD)/svm/uno_ctl.ko
# R4 of gap 2.3: the service VM's kernel is the D1 guest kernel + tun/tap and the bridge (svm/guest/linux-svm.fragment)
SVM_GUEST_KDIR := $(BUILD)/svm/linux
SVM_LINUX    := $(SVM_GUEST_KDIR)/bzImage
M1S_PAUSE    ?= 300
M1S_HAS_PAUSE := $(call m1s_bit,128)
# NVMe (26.11, docs/NVME_STAND.md): M1S_TESTS with 512 — the stand has sDDF's NVMe driver as a PD of its own
# (build/m1v/libvmm/dep/sddf/drivers/blk/nvme + m1v/patches/sddf) on the controller at PCI 00:0M1S_NVME_DEV.0, its
# INTx on I/O APIC pin M1S_NVME_PIN, BAR0 at M1S_NVME_BAR0 (what the firmware assigned: the driver refuses another
# address and prints the real one). The manager is the driver's only client (manager/sel4/mgr/src/blk.rs) and runs
# the self-test "identify, read, write, read back, flush" (scripts/m1/steps/nvme.json). In QEMU the device is
# -device nvme on a fresh 64 MiB raw image, out/m1v/nvme.img. VT-x stand only (M1S_VTX=1); M1S_NVME_DEBUG=1 builds
# the driver with its own log (-DDEBUG_DRIVER). Never a real disk here: the image is a file.
M1S_HAS_NVME := $(call m1s_bit,512)
M1S_NVME_DEV ?= 4
M1S_NVME_PIN ?= 11
M1S_NVME_BAR0 ?= 0xFEBE0000
M1S_NVME_DEBUG ?= 0
# docs/PCI_WINDOW.md: M1S_NVME_WINDOW=pci builds the laptop image's way, in directories of its own (out/m1v-win):
# BAR0 through a window the capDL initialiser moves to the first NVMe controller found, the driver finds the same
# device, MSI instead of the I/O APIC pin. M1S_NVME_DEV then only says where QEMU puts the device (M1S_NVME_BUS:
# behind that bridge, e.g. a pcie-root-port from M1S_QEMU_EXTRA on M1S_MACHINE=q35). make m1-nvme-window-check runs
# the three placements.
M1S_NVME_IRQ  ?= $(if $(filter pci,$(M1S_NVME_WINDOW)),msi,ioapic)
M1S_NVME_BUS  ?=
M1S_MACHINE   ?= pc
M1S_QEMU_EXTRA ?=
M1S_NVME_IMG := $(M1S_OUT)/nvme.img
# the installer's stand (docs/INSTALLER.md): M1S_TESTS with 1024 (and 512) — the GPT of docs/AB_SLOTS.md §5 written to
# the disk, read back and parsed (scripts/m1/steps/install.json); the image is then 2 GiB (sparse)
M1S_HAS_INSTALL := $(call m1s_bit,1024)
M1S_NVME_IMG_SIZE ?= $(if $(M1S_HAS_INSTALL),2G,64M)
ifneq ($(M1S_HAS_INSTALL),)
ifeq ($(M1S_HAS_NVME),)
$(error M1S_TESTS with 1024 (the installer) needs 512 (the NVMe driver) too)
endif
endif
# The A/B stand (docs/AB_STAND.md): M1S_TESTS with 2048 (and 512) — after the self-tests the manager reads uno-state,
# marks the booted slot healthy after M1S_AB_STABLE_S seconds (a pending slot also needs the gateway link: the stand's
# stub M1S_AB_LINK, 1 confirmed; 0 never — after M1S_AB_LINK_S seconds the manager resets the machine: the "bad
# update" image, built in out/m1v-nolink), stages an update offered in the mailbox on uno-data, resets (0xCF9).
M1S_HAS_AB     := $(call m1s_bit,2048)
M1S_AB_STABLE_S ?= 5
M1S_AB_LINK_S   ?= 20
M1S_AB_LINK     ?= 1
ifneq ($(M1S_HAS_AB),)
ifeq ($(M1S_HAS_NVME),)
$(error M1S_TESTS with 2048 (A/B) needs 512 (the NVMe driver) too)
endif
endif
# The installer's payload (docs/INSTALLER.md steps 4–5, built into the manager by manager/sys/payload.S): the ESP image —
# FAT32 of M1S_ESP_MIB MiB with \EFI\BOOT\BOOTX64.EFI and \EFI\uno\shimx64.efi (B's loader and shim when
# M1S_ESP_BOOTX64 / M1S_ESP_SHIM name them, placeholders otherwise; scripts/m1/mkesp.sh) — and the system image to
# install: the plain stand's last build in M1S_PAYLOAD_SYS (sel4_32.elf + loader.img), packed by uno-image-sign and
# signed with the TEST key of build/image-sign (QEMU only, docs/IMAGE_SIGNING.md §4; the production key signs through
# the gate, never here). M1S_IMAGE_VERSION: the image version the installer records in uno-state.
M1S_PAYLOAD_SYS ?= $(ROOT)/out/m1v
M1S_PAYLOAD_DIR := $(M1S_OUT)/payload
M1S_PAYLOAD_ESP := $(M1S_PAYLOAD_DIR)/esp.img
M1S_PAYLOAD_IMG := $(M1S_PAYLOAD_DIR)/system.img
# the data component of every stand image: the kernel's command line for QEMU's COM1 (the EFI loader reads it)
M1S_PAYLOAD_CONF ?= $(ROOT)/scripts/m1/stand.conf
M1S_ESP_MIB     ?= 40
M1S_ESP_BOOTX64 ?=
M1S_ESP_SHIM    ?=
# Secure Boot chain in the ESP (B's hw/esp-shim.sh via mkesp.sh): the directory of the signed shim binaries and the MOK
# certificate; M1S_ESP_BOOTX64 must then be the MOK-signed loader (make efi-sign). Empty: the plain loader.
M1S_ESP_SHIM_DIR ?=
M1S_ESP_MOK_DER  ?=
M1S_IMAGE_VERSION ?= 1
M1S_IMAGE_TARGET  := x86_64-uefi-laptop
IMAGE_KEYDIR   := $(ROOT)/build/image-sign
IMAGE_TEST_KEY := $(IMAGE_KEYDIR)/test-image.key
IMAGE_TRUSTED  ?= $(IMAGE_KEYDIR)/trusted.keys
# The gate path: M1S_PAYLOAD_SIGNED names a system image signed at the gate; it is copied as
# the payload and verified against IMAGE_TRUSTED (the deployment's trusted.keys), never re-signed here.
M1S_PAYLOAD_SIGNED ?=
ifneq ($(M1S_HAS_INSTALL),)
ifneq ($(filter m1-sel4,$(MAKECMDGOALS)),)
ifeq ($(wildcard $(M1S_PAYLOAD_SYS)/loader.img),)
$(error the installer's payload needs a system image to install: build the plain stand first (make m1-sel4 M1S_VTX=1 M1S_TESTS=512) or point M1S_PAYLOAD_SYS at a directory with sel4_32.elf and loader.img)
endif
endif
endif

$(M1S_PAYLOAD_ESP): scripts/m1/mkesp.sh $(M1S_ESP_BOOTX64) $(M1S_ESP_SHIM)
	@mkdir -p $(@D)
	ESP_SHIM_DIR="$(M1S_ESP_SHIM_DIR)" ESP_MOK_DER="$(M1S_ESP_MOK_DER)" scripts/m1/mkesp.sh $@ $(M1S_ESP_MIB) "$(M1S_ESP_BOOTX64)" "$(M1S_ESP_SHIM)"

# docs/AB_STAND.md: the gate scenario «install → update → bad update → rollback by itself» in QEMU (KVM, Intel).
# `make ab-gate M1S_VTX=1`: builds the plain A/B image (M1S_TESTS=2560, out/m1v), the "bad update" image (the same
# with M1S_AB_LINK=0, out/m1v-nolink), the installer (M1S_TESTS=1536, payload = out/m1v as v1), signs out/m1v as v2
# and out/m1v-nolink as v3 (TEST key), runs the installer on a fresh disk, then scripts/m1/ab_scenario.py: the host
# plays the loader (image/abtool `decide`: the record, the slot's image verified and extracted) and the gateway (the
# mailbox), restarts QEMU on every reset and checks each boot's lines. Result: out/ab-gate/result.json.
# AB_GATE_HW=1: the gate on the hardware variants instead of the stand's (as the hardware build makes them):
# v-sys = M1HW_TESTS 2624 (service VM, NVMe, A/B) and v-inst = 1536 (NVMe, install; the manager draws the screen and asks on a USB keyboard — the scenario types STERET over QMP), the disk found
# through the PCI window (M1S_NVME_WINDOW=pci, docs/PCI_WINDOW.md: no fixed BAR0, MSI), no reset loop after the
# verdict (M1HW_AUTORESET_S=0); the images carry the variants' own variant.conf (seL4 console on COM2), so the
# scenario reads COM2. The "bad update" v3 is the same v-sys with M1S_AB_LINK=0 (out/m1v-hw2624-nolink-win).
# Everything goes to out/ab-gate-hw; the stand's gate (AB_GATE_HW=0) is untouched.
AB_GATE_HW   ?= 0
ab_gate_hw   = $(filter 1,$(AB_GATE_HW))
AB_GATE_OUT := $(ROOT)/out/ab-gate$(if $(ab_gate_hw),-hw)
AB_TOOL      = $(IMAGE_TARGET)/release/uno-abtool
.PHONY: ab-gate ab-tool ab-gate-images ab-gate-run
ab-tool:
	cd $(IMAGE_DIR) && CARGO_TARGET_DIR=$(IMAGE_TARGET) nice -n 10 cargo build --locked --offline -j $(IMAGE_JOBS) --release -p uno-abtool

# The gate with the real boot chain (docs/AB_STAND.md §3, 26.11 pm): QEMU `pc` + OVMF, our EFI loader (boot/efi,
# step 5: disk.rs) boots the slot that uno-state says; the installer comes on a stick (scripts/m1/mkstick.sh) and
# writes the disk — the loader itself as \EFI\BOOT\BOOTX64.EFI of the ESP. The NVMe driver's BAR0 is baked in: under
# OVMF the firmware assigns another address than SeaBIOS (the loader prints it: "pci: NVMe …"), AB_GATE_NVME_BAR0.
# what OVMF assigns on q35 with the 64-bit window off (the loader's "pci: NVMe 00:04.0 … BAR0 0x81080000 line 10", 26.11)
AB_GATE_NVME_BAR0 ?= 0x81080000
AB_GATE_NVME_PIN  ?= 10
# q35 (26.11: the disk boots through the loader on q35; OVMF with Secure Boot needs q35 anyway)
AB_GATE_MACHINE   ?= q35
AB_GATE_OVMF_CODE ?= /usr/share/OVMF/OVMF_CODE_4M.fd
AB_GATE_OVMF_VARS ?= /usr/share/OVMF/OVMF_VARS_4M.fd
AB_GATE_DISK_MIB  ?= 2048
ab_gate_mk = M1S_VTX=1 JOBS=$(JOBS) M1S_NVME_BAR0=$(AB_GATE_NVME_BAR0) M1S_NVME_PIN=$(AB_GATE_NVME_PIN)
# the hardware variants (AB_GATE_HW=1): the system and the installer image, plus the no-link twin of v-sys
ab_gate_hw_mk = M1S_NVME_WINDOW=pci M1HW_AUTORESET_S=0 JOBS=$(JOBS)
ab_gate_sys  = $(if $(ab_gate_hw),$(ROOT)/out/m1v-hw2624-win,$(ROOT)/out/m1v)
ab_gate_nolink = $(if $(ab_gate_hw),$(ROOT)/out/m1v-hw2624-nolink-win,$(ROOT)/out/m1v-nolink)
ab_gate_inst = $(if $(ab_gate_hw),$(ROOT)/out/m1v-hw1536-inst-win-kbd,$(ROOT)/out/m1v-inst)
ab_gate_sys_conf = $(if $(ab_gate_hw),$(HW_STAGE)/v-sys/variant.conf,$(M1S_PAYLOAD_CONF))
ab_gate_inst_conf = $(if $(ab_gate_hw),$(HW_STAGE)/v-inst/variant.conf,$(M1S_PAYLOAD_CONF))
ab_gate_console = $(if $(ab_gate_hw),com2,com1)
ab_gate_images_note = $(if $(ab_gate_hw),the hardware variants v-sys 2624 and v-inst 1536 through the PCI window (COM2),the stand's images 2560/1536 with the fixed BAR0)
# 1 version, 2 build, 3 the build directory (sel4_32.elf + loader.img), 4 the data (the kernel's command line), 5 out
ab_gate_pack = $(IMAGE_SIGN) pack --target $(M1S_IMAGE_TARGET) --version $(1) --epoch 0 --build "$(2)" \
		--kernel $(3)/sel4_32.elf --system $(3)/loader.img --data $(4) --out $(5).unsigned && \
	$(IMAGE_SIGN) sign-test --key $(IMAGE_TEST_KEY) --in $(5).unsigned --out $(5) && rm -f $(5).unsigned && \
	$(IMAGE_SIGN) verify --keys $(IMAGE_TRUSTED) --target $(M1S_IMAGE_TARGET) $(5)
ab-gate-images: efi-loader
ifneq ($(ab_gate_hw),)
	$(MAKE) m1-hw $(ab_gate_hw_mk) M1HW_TESTS=2624 M1HW_VAR=v-sys M1S_AB_LINK=1
	$(MAKE) m1-hw $(ab_gate_hw_mk) M1HW_TESTS=2624 M1HW_VAR=v-sys-nolink M1S_AB_LINK=0
	rm -f $(ab_gate_inst)/payload/esp.img # make does not see a changed M1S_ESP_* (the hardware build does the same)
	$(MAKE) m1-hw $(ab_gate_hw_mk) M1HW_TESTS=1536 M1HW_VAR=v-inst M1S_PAYLOAD_SYS=$(ab_gate_sys) M1S_ESP_BOOTX64=$(EFI_LOADER)
	mdir -i $(ab_gate_inst)/payload/esp.img ::/EFI/BOOT
else
	$(MAKE) m1-sel4 $(ab_gate_mk) M1S_TESTS=2560 M1S_AB_LINK=1
	$(MAKE) m1-sel4 $(ab_gate_mk) M1S_TESTS=2560 M1S_AB_LINK=0
	rm -f $(ab_gate_inst)/payload/esp.img # make does not see a changed loader behind M1S_ESP_BOOTX64
	$(MAKE) m1-sel4 $(ab_gate_mk) M1S_TESTS=1536 M1S_ESP_BOOTX64=$(EFI_LOADER)
endif
	@mkdir -p $(AB_GATE_OUT)
	$(call ab_gate_pack,2,$(shell git -C $(ROOT) rev-parse --short HEAD 2>/dev/null || echo unknown),$(ab_gate_sys),$(ab_gate_sys_conf),$(AB_GATE_OUT)/v2.img)
	$(call ab_gate_pack,3,$(shell git -C $(ROOT) rev-parse --short HEAD 2>/dev/null || echo unknown)-nolink,$(ab_gate_nolink),$(ab_gate_sys_conf),$(AB_GATE_OUT)/v3.img)
	$(call ab_gate_pack,1,$(shell git -C $(ROOT) rev-parse --short HEAD 2>/dev/null || echo unknown)-installer,$(ab_gate_inst),$(ab_gate_inst_conf),$(AB_GATE_OUT)/installer.img)
	scripts/m1/mkstick.sh $(AB_GATE_OUT)/stick.img $(EFI_LOADER) $(AB_GATE_OUT)/installer.img

ab-gate-run: ab-tool
	@mkdir -p $(AB_GATE_OUT)
	rm -f $(AB_GATE_OUT)/disk.img && truncate -s $(AB_GATE_DISK_MIB)M $(AB_GATE_OUT)/disk.img
	python3 -I scripts/m1/ab_scenario.py --disk $(AB_GATE_OUT)/disk.img --abtool $(AB_TOOL) --keys $(IMAGE_TRUSTED) \
		--target $(M1S_IMAGE_TARGET) --update 2=$(AB_GATE_OUT)/v2.img --update 3=$(AB_GATE_OUT)/v3.img \
		--efi $(AB_GATE_OVMF_CODE) --vars $(AB_GATE_OVMF_VARS) --stick $(AB_GATE_OUT)/stick.img \
		--machine $(AB_GATE_MACHINE) --cpu '$(M1S_CPU)' --accel $(M1S_ACCEL) --mem $(M1S_MEM) --nvme-dev $(M1S_NVME_DEV) \
		--stable-s $(M1S_AB_STABLE_S) --link-s $(M1S_AB_LINK_S) --console $(ab_gate_console) $(if $(ab_gate_hw),--kbd) --images "$(ab_gate_images_note)" --out $(AB_GATE_OUT)

ab-gate: ab-gate-images ab-gate-run

ifneq ($(M1S_PAYLOAD_SIGNED),)
$(M1S_PAYLOAD_IMG): $(M1S_PAYLOAD_SIGNED) $(IMAGE_TRUSTED) FORCE | image-sign
	@mkdir -p $(@D)
	$(IMAGE_SIGN) verify --keys $(IMAGE_TRUSTED) --target $(M1S_IMAGE_TARGET) --min-version $(M1S_IMAGE_VERSION) $(M1S_PAYLOAD_SIGNED)
	cp $(M1S_PAYLOAD_SIGNED) $@
else
$(M1S_PAYLOAD_IMG): $(M1S_PAYLOAD_SYS)/loader.img $(M1S_PAYLOAD_SYS)/sel4_32.elf $(M1S_PAYLOAD_CONF) $(IMAGE_TRUSTED) | image-sign
	@mkdir -p $(@D)
	$(IMAGE_SIGN) pack --target $(M1S_IMAGE_TARGET) --version $(M1S_IMAGE_VERSION) --epoch 0 \
		--build "$(shell git -C $(ROOT) rev-parse --short HEAD 2>/dev/null || echo unknown)" \
		--kernel $(M1S_PAYLOAD_SYS)/sel4_32.elf --system $(M1S_PAYLOAD_SYS)/loader.img --data $(M1S_PAYLOAD_CONF) --out $@.unsigned
	$(IMAGE_SIGN) sign-test --key $(IMAGE_TEST_KEY) --in $@.unsigned --out $@
	rm -f $@.unsigned
	$(IMAGE_SIGN) verify --keys $(IMAGE_TRUSTED) --target $(M1S_IMAGE_TARGET) $@
endif
m1s_nvme_qemu = -- $(M1S_QEMU_EXTRA) -drive file=$(M1S_NVME_IMG)$(comma)if=none$(comma)format=raw$(comma)id=nvme0 \
	-device nvme$(comma)drive=nvme0$(comma)serial=UNO-NVME-0001$(comma)$(if $(M1S_NVME_BUS),bus=$(M1S_NVME_BUS)$(comma))addr=0x$(M1S_NVME_DEV).0
# USB network in M1 (docs/USBNET.md §6, M1S_USBNET=1): the PD «usb» (A's xHCI + usbnet/) on a qemu-xhci at slot
# M1S_USB_DEV with QEMU's usb-net adapter; step 1 is link-only (no net broker in M1 yet): the run checks that the
# adapter's link came up (USBNET|link up in run.log). Measured 26.11 on Intel (QEMU 11.1.2, pc, SeaBIOS, no other PCI
# devices): slot 5 -> BAR0 0xfebfc000, IRQ 10 pin A. Not with M1S_TESTS 512 (NVMe: both want the 0xCF8 ports).
M1S_USBNET   ?= 0
m1s_usbnet   := $(filter 1,$(M1S_USBNET))
M1S_USB_DEV  ?= 5
M1S_USB_BAR0 ?= 0xfebfc000
M1S_USB_PIN  ?= 10
M1S_USB_POLICY ?= ecm
# M1S_USB_WINDOW=pci (docs/USBNET.md §6): the laptop image's way and the only one next to NVMe — the first xHCI through
# the PCI window, polled every 10 ms, no 0xCF8 for the usb PD (meta.py --usb-xhci any:pci:none); M1S_USB_DEV/BAR0/PIN
# then only say where QEMU puts the controller (M1S_USB_DEV) — any slot works. fixed (default): as before.
M1S_USB_WINDOW ?= fixed
m1s_usb_xhci = $(if $(filter pci,$(M1S_USB_WINDOW)),any:pci:none,00:0$(M1S_USB_DEV).0:$(M1S_USB_BAR0):$(M1S_USB_PIN))
M1S_USB_MAC  ?= 52:54:00:aa:bb:01
# M1S_BROKER=1 (with M1S_USBNET=1; docs/USBNET.md §6 step 2): Spark's broker PD as the client of the sDDF net system
# over the usb PD. broker.elf is built from Spark's broker (../spark/cell-system/broker/, BK_SCREEN=0) and taken from M1S_BROKER_ELF.
# The check: the broker reaches its gateway step and, with nobody at 10.0.2.2:41443, reports `step gateway error 3x`.
M1S_BROKER   ?= 0
m1s_broker   := $(filter 1,$(M1S_BROKER))
M1S_BROKER_ELF ?= $(HOME)/spark-d/cell-system/out/sddf-x86_64_generic_vtx/broker.elf
m1s_broker_check = grep -a -E '^step ' $(M1S_OUT)/run.log | head -12; \
	grep -a -q -E '^step gateway error 3[0-9]' $(M1S_OUT)/run.log && echo "[m1-broker] broker up to the gateway step (no gateway: error 3x): PASS" \
	|| { echo "[m1-broker] no gateway step from the broker: FAIL"; rc=1; };
# M1S_KBD=1 in QEMU: a qemu-xhci at slot M1S_KBD_DEV with QEMU's usb-kbd; scripts/v5/run_amd.py presses the keys of the
# step file (QMP send-key). M1S_KBD_ANSWER: erase (s t e r e t ret: the install runs), other (x ret) or esc — the
# installer refuses and the run checks that the disk is still all zeros (nothing written).
M1S_KBD_DEV  ?= 5
M1S_KBD_ANSWER ?= erase
m1s_kbd_answer = $(if $(filter-out erase,$(M1S_KBD_ANSWER)),_$(M1S_KBD_ANSWER))
m1s_kbd_refused = $(filter other esc,$(M1S_KBD_ANSWER))
m1s_kbd_qemu = -device qemu-xhci$(comma)id=xhci$(comma)addr=0x$(M1S_KBD_DEV).0 -device usb-kbd$(comma)bus=xhci.0
# M1S_KBD_DISK=used: the disk is someone's before the run (26.11) — its first 64 MiB random, then a GPT as
# Windows makes it (ESP, MSR, a basic data partition; sgdisk), a copy kept as nvme.img.before; a refusal must leave
# every byte as it was, an erase must leave our five partitions and none of theirs. blank (default): a zero disk.
M1S_KBD_DISK ?= blank
m1s_kbd_used = $(filter used,$(M1S_KBD_DISK))
m1s_kbd_prefill = dd if=/dev/urandom of=$(M1S_NVME_IMG) bs=1M count=64 conv=notrunc status=none && \
	sgdisk -o -n 1:2048:+100M -t 1:EF00 -c "1:EFI system partition" -n 2:0:+16M -t 2:0C01 -c "2:Microsoft reserved partition" \
	-n 3:0:+1G -t 3:0700 -c "3:Basic data partition" $(M1S_NVME_IMG) >/dev/null && sgdisk -p $(M1S_NVME_IMG) | tail -4 && \
	cp --sparse=always $(M1S_NVME_IMG) $(M1S_NVME_IMG).before
m1s_kbd_ref = $(if $(m1s_kbd_used),$(M1S_NVME_IMG).before,/dev/zero)
m1s_kbd_check = $(if $(m1s_kbd_refused),if cmp -s -n $$(stat -c %s $(M1S_NVME_IMG)) $(M1S_NVME_IMG) $(m1s_kbd_ref); \
	then echo "[m1-kbd] answer $(M1S_KBD_ANSWER): every byte of the disk as before the run ($(M1S_KBD_DISK) disk: cmp with $(m1s_kbd_ref)$(if $(m1s_kbd_used),,: all zeros)) $$(stat -c %s $(M1S_NVME_IMG)) bytes: PASS"; \
	else echo "[m1-kbd] answer $(M1S_KBD_ANSWER): the disk was written: FAIL"; cmp -n $$(stat -c %s $(M1S_NVME_IMG)) $(M1S_NVME_IMG) $(m1s_kbd_ref) | head -1; rc=1; fi; \
	sgdisk -p $(M1S_NVME_IMG) 2>&1 | grep -E -i 'not present|invalid|Number|^ +[0-9]' | head -5;,$(if $(m1s_kbd_used),sgdisk -p $(M1S_NVME_IMG) | tail -6; \
	if sgdisk -p $(M1S_NVME_IMG) | grep -q uno-slot-a && ! sgdisk -p $(M1S_NVME_IMG) | grep -q -E 'Basic data|Microsoft'; \
	then echo "[m1-kbd] used disk: our table replaced theirs: PASS"; else echo "[m1-kbd] used disk: their table is still there: FAIL"; rc=1; fi;))
m1s_usb_qemu = -device qemu-xhci$(comma)id=xhci$(comma)addr=0x$(M1S_USB_DEV).0 -netdev user$(comma)id=usbn0 \
	-device usb-net$(comma)id=usbnet0$(comma)bus=xhci.0$(comma)netdev=usbn0$(comma)mac=$(M1S_USB_MAC)
# the check after the run (a variable: the pattern has commas, which $(if ...) would split)
m1s_usbnet_check = grep -a -E '^(XHCI|USBNET)\|' $(M1S_OUT)/run.log | head -20; \
	grep -a -q -E 'USBNET\|link up, MAC [0-9a-f:]+ \((CDC-ECM|RNDIS), promiscuous\)' $(M1S_OUT)/run.log \
	&& echo "[m1-usbnet] USB adapter link up: PASS" || { echo "[m1-usbnet] no USB adapter link: FAIL"; rc=1; };
# Gap 4.1 (docs/GUEST_KERNEL_41.md): M1S_G41=1 — the cell VMMs of the stand (IMAGE_VMM, and IMAGE_VMM_SMP) boot the
# product guest kernel (make product-kernel) instead of libvmm's prebuilt one; the plain VMM gets the vmgenid device
# (d2/vmgenid.c, a new ID at every RESTORE) and puts uno_g41=1 on the guest's command line, whose init then checks
# the kernel under the VMM (UNO_G41|TEST lines; scripts/guest41/check_log.py on the console log after the run).
# B3 with the product kernel: B3_LINUX=$(PRODUCT_LINUX) (make g41-b3).
M1S_G41      ?= 0
PRODUCT_KDIR := $(BUILD)/product/linux
PRODUCT_LINUX := $(PRODUCT_KDIR)/bzImage
M1S_CELL_LINUX = $(if $(filter 1,$(M1S_G41)),$(PRODUCT_LINUX),$(V5_LINUX))
# (B3: the stubborn guest's kernel warns "page allocation failure" with a Call Trace when virtio-mem cannot
# move its data; scripts/m1/run.py --allow-virtio-mem-alloc-warn lets exactly those through)
B3_LIBVMM    := $(BUILD)/b3/libvmm
V13_LIBVMM   := $(BUILD)/v13/libvmm
# CELLALL (docs/CELL_VMM_ALL.md): M1S_CELLALL=1 — IMAGE_VMM of the stand is the ONE cell VMM with everything (several
# vCPUs and SET_VCPUS, virtio-mem and SET_MEM_MAX, snapshots of such a VM, vmgenid, disk and network on PCI, the power
# button, the wall clock; manager/sys/cell_all.mk on the libvmm tree of scripts/cellall/prepare-libvmm.sh) in place of
# the plain one; needs M1S_G41=1 (the product guest kernel). With M1S_TESTS=64 the service VM also runs its stand
# (svm/guest/unoctl_all.c, scripts/m1/steps/svm_cellall.json). Default 0: nothing changes.
M1S_CELLALL  ?= 0
CELLALL_LIBVMM := $(BUILD)/cellall/libvmm
M1S_HAS_CELLALL := $(filter 1,$(M1S_CELLALL))
ifneq ($(M1S_HAS_CELLALL),)
ifneq ($(M1S_G41),1)
$(error M1S_CELLALL=1 needs M1S_G41=1: the CELLALL VMM boots the product guest kernel (make product-kernel))
endif
endif
# Gap 5.1 step 5 (docs/SNAP_CELL_51.md): M1S_FORK64=1 (with M1S_TESTS=64 and M1S_G41=1: vmgenid) — the service VM
# also runs FORK of a VM with a disk and a network under load, the child on a MAC of its own (svm/guest/unoctl_fork.c,
# scripts/m1/steps/svm_fork.json). Default 0: nothing changes. Since 19.11 (CLONE_IDENTITY §6.4) it also builds the
# plain VMM with virtio-vsock and the guest agent (manager/sys/m1.mk M1_VSOCK=1): the child's guest takes FORK's MAC and
# IPv4 from its VMM over vsock (UXI2), no longer from block 2 of its disk.
M1S_FORK64   ?= 0
M1S_HAS_FORK64 := $(if $(M1S_HAS_SVM),$(filter 1,$(M1S_FORK64)))
ifeq ($(M1S_FORK64),1)
ifeq ($(M1S_HAS_SVM),)
$(error M1S_FORK64=1 needs the service VM's stand (M1S_TESTS with 64))
endif
ifneq ($(M1S_G41),1)
$(error M1S_FORK64=1 needs M1S_G41=1: the child's guest sees the FORK through vmgenid (the product guest kernel))
endif
endif
# Gap 2.1, first piece (docs/SVM_NODE.md): M1S_NODE=1 (with M1S_TESTS=64) — the service VM's image also carries the node
# bundle (mkfs.xfs, nft, GNU cp: scripts/svm/node-bundle.sh, Ubuntu 24.04 .debs pinned in svm/guest/node-debs.lock;
# sshd is the base rootfs's) and the service VM, after its other checks, runs svm/guest/svm_node: XFS with reflink for VM
# images, sshd, a bridge and nft (scripts/m1/steps/svm_node.json). Default 0: no bundle, no node checks; either way the
# kernel has XFS and nf_tables (svm/guest/linux-svm.fragment) and the base rootfs is without libvmm's benchmark tools
# (scripts/svm/trim-rootfs.py: the image is loaded into the pool's chunks)
M1S_NODE     ?= 0
M1S_HAS_NODE := $(if $(M1S_HAS_SVM),$(filter 1,$(M1S_NODE)))
SVM_NODE_DIR := $(BUILD)/svm/node
B3_LINUX     ?= $(BUILD)/d1/linux/bzImage
# FORK64 steps: with M1S_QUIET_WAKE=1 the child's VMM holds its console lines until the guest is back, so its
# "UNO_ID DONE" line reaches the log after the manager's "identity done" that answers it: svm_fork_quiet.json has the
# same steps and patterns with these two swapped (dc83cc7). The step is not skipped: it waits for the line in the
# order the image really prints it.
m1s_fork_steps  = $(if $(filter 1,$(M1S_QUIET_WAKE)),svm_fork_quiet,svm_fork)
ifneq ($(m1s_keys),)
M1S_STEPS    ?= scripts/m1/steps/keys$(if $(m1s_keys_usb),_usb).json
endif
ifneq ($(m1s_bench),)
ifeq ($(M1S_HAS_SVM),)
$(error M1S_BENCH needs the service VM's stand (M1S_TESTS with 64))
endif
ifneq ($(M1S_G41),1)
$(error M1S_BENCH needs M1S_G41=1: the bench guest is the product kernel's)
endif
ifeq ($(wildcard $(M1S_BENCH_SQSH)),)
$(error M1S_BENCH needs M1S_BENCH_SQSH=<the agent's squashfs> (the bench agent's image; its scripts are not in this repository))
endif
M1S_STEPS    ?= scripts/m1/steps/svm_bench.json
endif
M1S_STEPS    ?= $(subst $(space),$(comma),$(strip $(if $(call m1s_bit,1),scripts/m1/steps/cells.json) $(if $(call m1s_bit,2),scripts/m1/steps/vm.json) $(if $(call m1s_bit,4),scripts/m1/steps/ctl.json scripts/m1/steps/ctl13.json) $(if $(M1S_HAS_M2),scripts/m1/steps/m2.json) $(if $(M1S_HAS_B3),scripts/m1/steps/$(m1s_b3_steps).json) $(if $(M1S_HAS_C5),scripts/m1/steps/snap.json scripts/m1/steps/snap_fork.json scripts/m1/steps/snap_end.json) $(if $(M1S_HAS_SVM),scripts/m1/steps/svm.json scripts/m1/steps/svm_engine.json $(if $(M1S_HAS_CELLALL),scripts/m1/steps/svm_cellall.json) $(if $(M1S_HAS_FORK64),scripts/m1/steps/$(m1s_fork_steps).json) $(if $(M1S_HAS_NODE),scripts/m1/steps/svm_node.json)) $(if $(M1S_HAS_PAUSE),scripts/m1/steps/pause.json) $(if $(M1S_HAS_NVME),$(if $(filter pci,$(M1S_NVME_WINDOW)),scripts/m1/steps/nvme_window.json) scripts/m1/steps/nvme$(if $(m1s_kbd),_ro).json) $(if $(M1S_HAS_INSTALL),scripts/m1/steps/install$(if $(m1s_kbd),_kbd$(m1s_kbd_answer)).json) $(if $(M1S_HAS_AB),scripts/m1/steps/ab.json)))

.PHONY: m1-sel4 m1-sel4-run m1s-clean m1-nvme-window-check

# docs/PCI_WINDOW.md: one window image (out/m1v-win) at three NVMe placements: QEMU's 00:04.0, 00:05.0 with other
# devices in front (another BAR0, another INTx pin), and behind a PCIe root port on q35
m1-nvme-window-check:
	$(MAKE) m1-sel4 M1S_VTX=1 M1S_TESTS=512 M1S_NVME_WINDOW=pci
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=512 M1S_NVME_WINDOW=pci
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=512 M1S_NVME_WINDOW=pci M1S_NVME_DEV=5 \
		"M1S_QEMU_EXTRA=-device e1000,addr=0x3.0 -device virtio-rng-pci,addr=0x4.0"
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=512 M1S_NVME_WINDOW=pci M1S_MACHINE=q35 M1S_NVME_BUS=rp1 M1S_NVME_DEV=0 \
		"M1S_QEMU_EXTRA=-device pcie-root-port,id=rp1,chassis=1,slot=1,addr=0x3.0"

# docs/INSTALLER_KEYBOARD.md: the installer that asks (1536, the disk through the PCI window, a USB keyboard on a
# qemu-xhci) answered three ways over QMP: STERET + Enter (the install passes as without the keyboard), x + Enter and Esc
# (REFUSED, the disk stays all zeros), СТЕРЕТЬ on ЙЦУКЕН (c n t h t n m ret: the install passes)
.PHONY: m1-install-kbd-check
m1-install-kbd-check:
	$(MAKE) m1-sel4 M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=erase
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=other
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=esc
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=erase M1S_KBD_DISK=used
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=other M1S_KBD_DISK=used
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=esc M1S_KBD_DISK=used
	$(MAKE) m1-sel4-run M1S_VTX=1 M1S_TESTS=1536 M1S_NVME_WINDOW=pci M1S_KBD=1 M1S_KBD_ANSWER=ru

m1-sel4: $(M1S_IMG)

# the capDL initialiser's patches (scripts/m1/make-sdk.sh M1S_RUST_SEL4_PATCHES): the framebuffer window
# (manager/patches/rust-sel4, docs/USB_BOOT.md §2); P2 adds its own (p2/patches/rust-sel4) below
M1S_RS_PATCHES := $(sort $(wildcard $(ROOT)/manager/patches/rust-sel4/*.patch))
ifeq ($(m1s_vtx),)
$(M1S_BDIR)/elf/initialiser.elf: scripts/m1/make-sdk.sh scripts/v5/make-sdk.sh $(wildcard kernel-patches/svm/*.patch) \
		$(wildcard manager/patches/microkit/*.patch) $(wildcard manager/patches/rust-sel4/*.patch) scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) \
		manager/sys/ram_band.txt
	python3 -I scripts/m1/ram_band_check.py
	M1S_RUST_SEL4_PATCHES="$(M1S_RS_PATCHES)" JOBS=$(JOBS) scripts/m1/make-sdk.sh $(M1S_CONFIG)
else
# gap 1.1: the M1 tool and initialiser (as the SVM stand's) on the board of S2's SDK (its kernel: VT-x with the guest
# deadline, the VCPU snapshot and TSC scaling options; scripts/s2/make-sdk.sh checks them)
$(M1S_BDIR)/elf/initialiser.elf: $(M1V_KSDK)/board/$(M1S_BOARD)/$(M1S_CONFIG)/elf/initialiser.elf scripts/m1/make-sdk.sh \
		$(wildcard manager/patches/microkit/*.patch) $(wildcard manager/patches/rust-sel4/*.patch) scripts/linux/spark-patches/SHA256SUMS \
		manager/sys/ram_band.txt
	python3 -I scripts/m1/ram_band_check.py
	M1S_WORK=$(M1S_BUILD) M1S_BOARD_SDK=$(M1V_KSDK) M1S_BOARD=$(M1S_BOARD) M1S_RUST_SEL4_PATCHES="$(M1S_RS_PATCHES)" JOBS=$(JOBS) scripts/m1/make-sdk.sh $(M1S_CONFIG)

# the VT-x cell VMM's libvmm: S2's VMX tree + the D1 and V13 patches (as V13 = S1 tree + D1 + V13 on SVM); its sDDF
# + m1v/patches/sddf (the NVMe driver's device resources, docs/NVME_STAND.md)
$(M1V_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch s1/patches/libvmm/*.patch \
		s2/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s2/*.patch d1/patches/libvmm/*.patch v13/patches/libvmm/*.patch \
		m1v/patches/libvmm/*.patch m1v/patches/sddf/*.patch) \
		scripts/x1/prepare-libvmm.sh scripts/s2/prepare-libvmm.sh scripts/m1/prepare-libvmm-vtx.sh
	scripts/m1/prepare-libvmm-vtx.sh $(M1V_LIBVMM)
	@touch $@
endif

# V13 (docs/V13_VMM_REPORT.md): the cell VMM of the stand (IMAGE_VMM) is built on the V13 libvmm tree
# (D1: \_S5 and the reset register, the CPU profile hooks; + the virtio-net TX filter hook) with
# M1_V13=1 (manager/sys/m1.mk: ACPI power button, i8042, CPU profile check, frame filter). M1S_V13=0
# builds it as before (V5 tree, no uno-ctl 1.3 beyond the console ring and the address words).
M1S_V13      ?= 1
# R3 of gap 2.3 (docs/RING_CONTRACT_1110.md §5): the service VM's create/IO/pause/resume/destroy cycles (M1S_TESTS with 64)
M1S_R3_CYCLES ?= 100
# gap 1.1: R3's parallel load cycle asks for this many disk requests at once (1 on VT-x: docs/M1_VTX.md)
M1S_R3_PAR_MOST ?= $(if $(m1s_vtx),1,2)
# HW_ACCEPT §9 row 20: how many times R3's parallel load cycle runs (each must catch a PAUSE with requests in flight)
M1S_R3_PAR_CYCLES ?= 1
# R5 (gap 2.3 §5, docs/SNAP_CELL_51.md step 2): the service VM's SNAPSHOT-to-file/DESTROY/RESTORE cycles; with
# M1S_LAZY=1 its RESTOREs are lazy (100 cycles: M1S_R5_CYCLES=100)
M1S_R5_CYCLES ?= 5
# docs/X1_G1_HW.md day 2: M1S_WAKE_TRACE=1 (default) — the plain cell VMM logs where a restored VM's wake goes (one
# UNO_WAKE line per RESTORE, -DCELL_WAKE_TRACE); 0 = the VMM without it
M1S_WAKE_TRACE ?= 1
# docs/X1_G1_HW.md day 2: M1S_QUIET_WAKE=1 — the plain cell VMM started for a RESTORE holds its console lines until the
# guest is back (the debug console's characters are off the wake's path; the lines come later); day 3: so do the
# service VM's unoctl r5 (its and its backends' lines, until the first echo reply) and the manager (its lines from a
# RESTORE into a snapshot window on, until the service VM calls 1 s or more later: cargo feature quiet-wake); 0
# (default) = as before
M1S_QUIET_WAKE ?= 0
# gap 5.1 step 2: the stand's mutant "a RAM chunk goes to the guest before it is copied" (cell_vmm.c lazy_npf);
# the stand must FAIL with it. Never for a real image
M1S_LAZY_MUTANT ?= 0
# gap 5.1 step 3: the engine's mutant "Snapshot does not wait for a lazy restore's RAM" (b1/engine/sel4/mutant_lazy.go,
# uno-engine-check built with -tags lazymutant); stand 64 must FAIL at "engine: snapshot right after a lazy wake"
M1S_ENGINE_MUTANT ?= 0
M1S_VMM_LIBVMM = $(if $(m1s_vtx),$(M1V_LIBVMM),$(if $(filter 1,$(M1S_V13)),$(V13_LIBVMM),$(V5_LIBVMM)))
ifneq ($(m1s_hw),)
ifeq ($(m1s_vtx),)
$(error M1S_HW=1: the hardware image is the VT-x stand (M1S_VTX=1; the test server is Intel); use make m1-hw)
endif
ifeq ($(filter 1,$(M1S_TCG)),1)
$(error M1S_HW=1 with M1S_TCG=1: the TCG workaround has no place on hardware)
endif
ifneq ($(m1s_nic),)
ifneq ($(m1s_usbnet)$(m1s_broker)$(filter pci,$(M1S_USB_WINDOW)),11pci)
$(error M1S_NIC: next to the USB network through the PCI window, with the broker (M1S_USBNET=1 M1S_BROKER=1 M1S_USB_WINDOW=pci))
endif
endif
ifneq ($(m1s_live),)
ifneq ($(M1S_TESTS),0)
$(error M1S_LIVE: no tests (M1S_TESTS=0; make m1-hw M1HW_LIVE=1, docs/V_LIVE.md))
endif
ifneq ($(m1s_usbnet)$(m1s_broker)$(filter pci,$(M1S_USB_WINDOW)),11pci)
$(error M1S_LIVE: the broker over the USB network through the PCI window (M1S_USBNET=1 M1S_BROKER=1 M1S_USB_WINDOW=pci))
endif
ifneq ($(filter-out dynamic,$(M1HW_FB_PADDR))$(filter pci,$(M1S_NVME_WINDOW))$(M1HW_TCO)$(filter-out 0,$(M1HW_AUTORESET_S)),)
$(error M1S_LIVE: the boot loader's framebuffer (M1HW_FB_PADDR=dynamic), no NVMe window, no watchdog, no reset (M1HW_AUTORESET_S=0))
endif
else ifeq ($(shell echo $$(( $(M1S_TESTS) & (4|8|16|32|64|128|1024) ))),0)
$(error M1S_HW=1: only stands with the controller, the service VM or the installer show their verdict on the screen (M1S_TESTS with 4, 8, 16, 32, 64, 128 or 1024; docs/M1_HW.md))
endif
ifneq ($(shell echo $$(( $(M1S_TESTS) & 1024 ))),0)
ifeq ($(m1s_kbd),)
$(error M1S_HW=1 with 1024: the hardware installer must ask (M1S_KBD=1, docs/INSTALLER_KEYBOARD.md); the stand's stub erases without asking)
endif
endif
endif
ifneq ($(m1s_kbd),)
ifneq ($(shell echo $$(( $(M1S_TESTS) & 1788 )))$(filter pci,$(M1S_NVME_WINDOW)),1536pci)
$(error M1S_KBD=1: the installer without the controller and the service VM (M1S_TESTS with 1024 and 512, not 4/8/16/32/64/128) and M1S_NVME_WINDOW=pci (docs/INSTALLER_KEYBOARD.md))
endif
ifneq ($(m1s_usbnet),)
$(error M1S_KBD=1 with M1S_USBNET=1: one xHCI host PD (docs/INSTALLER_KEYBOARD.md))
endif
endif
ifneq ($(m1s_keys),)
ifneq ($(m1s_kbd),)
$(error M1S_KEYS=1 with M1S_KBD=1: the keyboards belong to one PD (docs/KBD_CHAT.md))
endif
ifneq ($(filter 1,$(M1S_KEYS_USB)),)
ifeq ($(m1s_usbnet),)
$(error M1S_KEYS_USB=1 needs M1S_USBNET=1: USB keyboards come through the usb PD (docs/KBD_CHAT.md))
endif
endif
ifneq ($(filter 1,$(M1S_KEYS_BROKER)),)
ifeq ($(m1s_broker),)
$(error M1S_KEYS_BROKER=1 needs M1S_BROKER=1)
endif
endif
ifneq ($(m1s_files_broker),)
ifeq ($(m1s_broker),)
$(error M1S_FILES_BROKER=1 needs M1S_BROKER=1)
endif
endif
endif
ifneq ($(m1s_vtx),)
ifneq ($(filter 0,$(M1S_V13))$(M1S_HAS_M2)$(M1S_HAS_B3)$(M1S_HAS_CELLALL),)
$(error M1S_VTX=1: the plain V13 cell VMM only so far (not M1S_V13=0, M1S_TESTS with 8 or 16, M1S_CELLALL; docs/M1_VTX.md))
endif
else
ifneq ($(M1S_HAS_NVME),)
$(error M1S_TESTS with 512 (NVMe) is the VT-x stand's: M1S_VTX=1 (docs/NVME_STAND.md))
endif
endif
# the guest deadline on VMEnter (M1S_DEADLINE=1): SVM's kernel-patches/svm/0012 + libvmm v5/0007, VT-x's vtx/0013 + s2/0002
m1s_deadline_cflag = $(if $(filter 1,$(M1S_DEADLINE)),$(if $(m1s_vtx),-DLIBVMM_VMX_DEADLINE,-DLIBVMM_SVM_DEADLINE))
$(M1S_IMG): $(M1S_BDIR)/elf/initialiser.elf $(M1S_VMM_LIBVMM)/.patched $(M1S_CELL_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(if $(M1S_HAS_M2),$(X2_LIBVMM)/.patched) $(if $(M1S_HAS_B3),$(B3_LIBVMM)/.patched) $(if $(M1S_HAS_SVM),$(SVM_KMOD) $(SVM_LINUX)) \
		$(if $(M1S_HAS_NODE),$(SVM_NODE_DIR)/.ok) \
		$(if $(M1S_HAS_CELLALL),$(CELLALL_LIBVMM)/.patched) $(if $(M1S_HAS_INSTALL),$(M1S_PAYLOAD_ESP) $(M1S_PAYLOAD_IMG)) FORCE \
		| $(if $(M1S_HAS_B3),$(B3_LINUX))
	@mkdir -p $(M1S_SYS) $(M1S_OUT)
	$(MAKE) -s -C $(M1S_SYS) -f $(ROOT)/manager/sys/m1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(M1S_SDK) MICROKIT_BOARD=$(M1S_BOARD) MICROKIT_CONFIG=$(M1S_CONFIG) BUILD_DIR=$(M1S_SYS) \
		LIBVMM=$(M1S_VMM_LIBVMM) SDDF=$(M1S_VMM_LIBVMM)/dep/sddf LINUX=$(M1S_CELL_LINUX) INITRD=$(V5_INITRD) M1_SRC=$(ROOT)/manager M1_ROOT=$(ROOT) M1_SYSROOT=$(M1S_BUILD)/sysroot \
		"M1_VMM_CFLAGS=$(m1s_deadline_cflag) $(if $(m1s_bench),-DCELL_BENCH) $(if $(filter 1,$(M1S_TCG)),-DCELL_QEMU_TCG) $(if $(M1S_TSC_SKEW_PPM),-DS1_TEST_TSC_SKEW_PPM=$(M1S_TSC_SKEW_PPM)) $(if $(filter 1,$(M1S_LAZY_MUTANT)),-DCELL_LAZY_MUTANT_MAP_BEFORE_COPY) $(if $(filter 1,$(M1S_WAKE_TRACE)),-DCELL_WAKE_TRACE)" $(if $(filter 1,$(M1S_V13)),M1_V13=1) \
		$(if $(filter 1,$(M1S_G41)),M1_G41=1) $(if $(filter 1,$(M1S_QUIET_WAKE)),M1_QUIET_WAKE=1) UNO_CPU_PROFILE=$(M1S_CPU_PROFILE) \
		$(if $(M1S_TSC_TOL_PPM),M1_TSC_TOL_PPM=$(M1S_TSC_TOL_PPM)) $(if $(filter 1,$(M1S_FORK_MUTANT)),M1_FORK_MUTANT=1) \
		$(if $(M1S_TSC_HANDOVER),M1_TSC_HANDOVER=$(M1S_TSC_HANDOVER)) \
		PYTHON=$(PYTHON_VENV) "M1_META_ARGS=--untyped $(M1S_UNTYPED) --tests $(M1S_TESTS) --churn $(M1S_CHURN) --churn-wide $(M1S_CHURN_WIDE) --ctl $(M1S_CTL) --ctl-rate $(M1S_CTL_RATE) --m2 $(M1S_M2) --b3 $(M1S_B3) --c5 $(M1S_C5) --pause $(M1S_PAUSE)$(if $(m1s_hw), --hw-fb $(M1HW_FB_PADDR)$(if $(filter-out 0,$(M1HW_AUTORESET_S)), --hw-reset))$(if $(M1HW_TCO), --tco $(M1HW_TCO) --tco-boot-s $(M1HW_TCO_BOOT_S) --tco-run-s $(M1HW_TCO_RUN_S) --tco-stop-s $(M1HW_TCO_STOP_S))$(if $(M1S_HAS_NVME), --nvme-dev $(M1S_NVME_DEV) --nvme-pin $(M1S_NVME_PIN) --nvme-bar0 $(M1S_NVME_BAR0) --nvme-irq $(M1S_NVME_IRQ)$(if $(filter pci,$(M1S_NVME_WINDOW)), --pci-window nvme))$(if $(M1S_HAS_AB), --ab-stable-s $(M1S_AB_STABLE_S) --ab-link-s $(M1S_AB_LINK_S) --ab-link $(M1S_AB_LINK))$(if $(m1s_usbnet), --usb-xhci $(m1s_usb_xhci) --usb-policy $(M1S_USB_POLICY)$(if $(m1s_broker), --spark-broker --usb-mac $(M1S_USB_MAC)$(if $(m1s_nic), --nic $(m1s_nic))))$(if $(m1s_kbd), --kbd)$(if $(m1s_live), --live $(M1S_LIVE))$(if $(m1s_keys), --keys$(if $(m1s_keys_broker), --keys-broker))$(if $(m1s_files), --files $(m1s_files)$(if $(m1s_files_broker), --files-broker))" \
		$(if $(M1S_HAS_NVME),M1_NVME=1 M1_NVME_DEV=$(if $(filter pci,$(M1S_NVME_WINDOW)),any,$(M1S_NVME_DEV)) M1_NVME_DEBUG=$(M1S_NVME_DEBUG) $(if $(filter msi,$(M1S_NVME_IRQ)),M1_NVME_MSI_VECTOR=0x3b)) $(if $(m1s_usbnet),M1_USBNET=1) $(if $(m1s_kbd),M1_KBD=1) $(if $(m1s_keys),M1_KEYS=1) $(if $(m1s_files),M1_FILES=1) $(if $(m1s_broker),M1_BROKER=1 M1_BROKER_ELF=$(M1S_BROKER_ELF)) $(if $(m1s_nic),M1_NIC=$(m1s_nic)) \
		$(if $(M1S_HAS_INSTALL),M1_INSTALL=1 M1_INSTALL_ESP=$(M1S_PAYLOAD_ESP) M1_INSTALL_IMAGE=$(M1S_PAYLOAD_IMG)) $(if $(M1S_HAS_AB),M1_AB=1) \
		$(if $(call m1s_bit,188),M1_CTL=1) $(if $(m1s_hw),M1_HW=1 M1_HW_TESTS=$(M1S_TESTS) M1_HW_AUTORESET_S=$(M1HW_AUTORESET_S) $(if $(M1HW_AUTORESET_FAIL_S),M1_HW_AUTORESET_FAIL_S=$(M1HW_AUTORESET_FAIL_S))) \
		$(if $(M1S_HAS_M2),M2_LIBVMM=$(X2_LIBVMM) X2_SRC=$(ROOT)/x2) \
		$(if $(M1S_HAS_B3),B3_LIBVMM=$(B3_LIBVMM) B3_LINUX=$(B3_LINUX) D1_SRC=$(ROOT)/d1) \
		$(if $(M1S_HAS_SVM),M1_SVM=1 SVM_LINUX=$(SVM_LINUX) SVM_KMOD=$(SVM_KMOD) R3_CYCLES=$(M1S_R3_CYCLES) R3_PAR_MOST=$(M1S_R3_PAR_MOST) R3_PAR_CYCLES=$(M1S_R3_PAR_CYCLES) R5_CYCLES=$(M1S_R5_CYCLES) R5_LAZY=$(M1S_LAZY) ENGINE_MUTANT=$(M1S_ENGINE_MUTANT) NODE=$(if $(M1S_HAS_NODE),1,0) FORK64=$(if $(M1S_HAS_FORK64),1,0) $(if $(m1s_bench),"BENCH=$(M1S_BENCH) $(M1S_BENCH_CONC) $(M1S_BENCH_HOT) $(M1S_BENCH_SECS) $(M1S_BENCH_SETTLE) $(M1S_BENCH_QUIET) $(M1S_BENCH_SPIN)" BENCH_SQSH=$(abspath $(M1S_BENCH_SQSH))) M1_VSOCK=$(if $(M1S_HAS_FORK64),1,0) SVM_NODE_DIR=$(SVM_NODE_DIR)) \
		$(if $(M1S_HAS_CELLALL),CELLALL_LIBVMM=$(CELLALL_LIBVMM)) \
		> $(M1S_SYS)/build.log 2>&1 || { grep -E -A8 '^error|Error|error:' $(M1S_SYS)/build.log | head -60; exit 1; }
	@grep -E '^warning' -A6 $(M1S_SYS)/build.log | head -40 || true
	cp $(M1S_SYS)/loader.img $@
	cp $(M1S_BDIR)/elf/sel4_32.elf $(M1S_OUT)/sel4_32.elf
	cp $(M1S_SYS)/report.txt $(M1S_OUT)/report.txt
	@ls -la $@

m1-sel4-run:
	@test -f $(M1S_IMG) || { echo "no $(M1S_IMG): run 'make m1-sel4' first"; exit 1; }
	@# keep the previous console log: a failed probe is otherwise overwritten by the next one (29.10, a lost guest panic text)
	@test ! -f $(M1S_OUT)/run.log || mv -f $(M1S_OUT)/run.log $(M1S_OUT)/run.prev.log
	@# NVMe: a fresh, empty 64 MiB disk image for every run (the self-test writes and reads it back)
	$(if $(M1S_HAS_NVME),rm -f $(M1S_NVME_IMG) $(M1S_NVME_IMG).before && truncate -s $(M1S_NVME_IMG_SIZE) $(M1S_NVME_IMG))
	$(if $(m1s_kbd_used),$(m1s_kbd_prefill))
	python3 -I scripts/m1/run.py --img $(M1S_IMG) --kernel $(M1S_OUT)/sel4_32.elf --cpu '$(M1S_CPU)' --mem $(M1S_MEM) \
		--accel $(M1S_ACCEL) --machine $(M1S_MACHINE) --steps $(M1S_STEPS) --timeout $(M1S_TIMEOUT) --log $(M1S_OUT)/run.log --result $(M1S_OUT)/run.json \
		$(if $(M1S_HAS_B3),--allow-virtio-mem-alloc-warn) $(if $(filter 1,$(M1S_TSC_REFUSAL)),--tsc-refusal) \
		$(if $(M1S_HAS_NVME),$(m1s_nvme_qemu)) $(if $(m1s_usbnet),$(if $(M1S_HAS_NVME),,--) $(m1s_usb_qemu) $(if $(m1s_keys_usb),$(m1s_keys_usb_qemu))) $(if $(m1s_kbd),$(m1s_kbd_qemu)); \
	rc=$$?; grep -a -E '(MGR|CTL)\|(RESULT|TIME|TEST|FAIL|PANIC)' $(M1S_OUT)/run.log; \
	$(if $(m1s_usbnet),$(m1s_usbnet_check)) \
	$(if $(m1s_kbd),$(m1s_kbd_check)) \
	$(if $(m1s_keys),$(m1s_keys_check)) \
	$(if $(m1s_broker),$(m1s_broker_check)) \
	$(if $(and $(filter 1,$(M1S_G41)),$(if $(m1s_bench),,1)),python3 -I scripts/guest41/check_log.py $(M1S_OUT)/run.log --tests $(M1S_TESTS) || rc=1;) exit $$rc

# 2.2: /dev/uno-ctl for the service VM's kernel (R4: the D1 guest kernel with tun/tap and the bridge, built in
# build/svm/linux; a prepared tree in build/svm/ktree)
$(SVM_LINUX): scripts/d1/build-guest-kernel.sh d1/guest/linux-d1.fragment svm/guest/linux-svm.fragment \
		$(wildcard d1/guest/patches/*.patch)
	JOBS=$(D1_KJOBS) scripts/d1/build-guest-kernel.sh $(SVM_GUEST_KDIR) svm/guest/linux-svm.fragment

# Gap 4.1 (docs/GUEST_KERNEL_41.md): the product guest kernel = the D1 guest kernel + guest41/linux-product.fragment
# (virtio-pci and virtio-mmio, ACPI power, vmgenid, virtio-mem, Docker/systemd built in, PTP_KVM kept, uname -r
# 7.1.0-uno41) -> build/product/linux/bzImage (nice -n 10, D1_KJOBS jobs).
.PHONY: product-kernel
product-kernel: $(PRODUCT_LINUX)

$(PRODUCT_LINUX): scripts/d1/build-guest-kernel.sh d1/guest/linux-d1.fragment guest41/linux-product.fragment \
		$(wildcard d1/guest/patches/*.patch)
	JOBS=$(D1_KJOBS) scripts/d1/build-guest-kernel.sh $(PRODUCT_KDIR) guest41/linux-product.fragment

# virtio-mem (B3) with the product kernel: make b3-check (the virtio-mem VMM, M1S_TESTS=16, its checks and
# scripts/b3/console_check.py) with B3_LINUX = the product kernel (add M1S_TCG=1 on the dev machine)
.PHONY: g41-b3
g41-b3: $(PRODUCT_LINUX)
	$(MAKE) --no-print-directory b3-check B3_LINUX=$(PRODUCT_LINUX)

# gap 2.1 (docs/SVM_NODE.md): the service VM's node bundle (Ubuntu 24.04 host: apt-get download, no root)
$(SVM_NODE_DIR)/.ok: scripts/svm/node-bundle.sh svm/guest/node-debs.lock $(V5_INITRD)
	scripts/svm/node-bundle.sh $(SVM_NODE_DIR) $(V5_INITRD)

$(SVM_KMOD): scripts/svm/build-module.sh svm/guest/uno_ctl.c svm/guest/uno_ctl_uapi.h svm/guest/Kbuild svm/uctl_dev.h \
		$(SVM_LINUX)
	D1_KDIR=$(SVM_GUEST_KDIR) JOBS=$(JOBS) scripts/svm/build-module.sh $(dir $@)

m1s-clean:
	rm -rf $(M1S_BUILD) $(M1S_OUT)

# ---- gap 1.1 on hardware: the M1 stand as a variant for the test server (docs/M1_HW.md) -------------------------
# The VT-x stand (M1S_VTX=1) built with M1S_HW=1: the controller also writes its verdict lines on the framebuffer
# (manager/sys/ctl_hw.c), a large "M1 PASS"/"M1 FAIL", and resets the machine M1HW_AUTORESET_S seconds later. The
# stand takes nothing else from QEMU: no disk, no network, no serial input; the guests' kernels and initrds are inside
# the image; the HPET (IOAPIC 0 pin 2), the RTC ports and the framebuffer are the server's own (docs/HW_ACCEPT.md §2).
# seL4's console goes to M1HW_PORT (COM2 = the BMC's serial-over-LAN on the test server). Nested KVM in the rehearsal, NOT hardware.
#   make m1-hw [M1HW_TESTS=32]    image + variant directory build/hw/stage/m1-s<tests> (hw/mkvariant.sh)
#   make hw-rehearsal-m1          OVMF -> GRUB (hw/43_uno_vmm's entry) -> seL4 in QEMU+KVM with -cpu host, no disk but
#                                 GRUB's, no NIC; the verdict from the screen ("M1 PASS"), then the whole COM2 log
#                                 against the stand's step files (scripts/hw/m1_log_check.py)
# v-live (M1S_LIVE above, docs/V_LIVE.md): make m1-hw M1HW_LIVE=1 (Spark's BK_SCREEN=1 broker) or 2 (BK_SCREEN=2) builds
# the variant v-live: no tests, the USB network through the PCI window and the broker, which draws the screen. Its
# rehearsal reads the broker's page (Spark's VGA font, M1HW_LIVE_FONT) up to `gateway error 3x` (nobody at the test
# gateway) and checks the log: the window at the loader's framebuffer, the manager done, the link up as M1HW_LIVE_KIND
M1HW_LIVE    ?= 0
m1hw_live    := $(filter 1 2,$(M1HW_LIVE))
M1HW_LIVE_FONT ?= $(HOME)/spark-gw/cells/manager/font_vga8x16.h
M1HW_LIVE_KIND ?= CDC-ECM|RNDIS
# the laptop's own Ethernet in v-live (docs/V_LIVE.md §5, M1S_NIC above): the drivers ready by default; M1HW_NIC= (empty)
# builds the system without the multiplexer (the usb PD alone, as up to 27.11)
M1HW_NIC     ?= e1000e
M1HW_TESTS   ?= $(if $(m1hw_live),0,32)
# v4 files on the stick: make m1-hw M1HW_LIVE=2 M1HW_FILES=1 (docs/V4_USB_FILES.md; M1HW_FILES below)
# v-live with the PD keys (docs/KBD_CHAT.md): M1HW_KEYS=1 — the laptop's keyboard (i8042, USB through the usb PD) to
# text; the rehearsal types the two visit lines once M1HW_KEYS_ON is on the broker's page and checks KEYS|line: in
# COM2. M1HW_KEYS_USB=1: QEMU's usb-kbd on the stick's xHCI instead of the i8042. M1HW_KEYS_BROKER=1: the text page
# to the broker too (its broker.elf must define bk_kbd_base; Spark exec/a-kbd): then the broker's own console lines
# "kbd: say <line>" (COM1, serial.log) and its chat on the screen (the OCR reads Latin only: «pokazhi tablicu», the RU sign).
M1HW_KEYS    ?= 0
m1hw_keys    := $(and $(m1hw_live),$(filter 1,$(M1HW_KEYS)))
M1HW_KEYS_USB ?= 0
m1hw_keys_usb := $(and $(m1hw_keys),$(filter 1,$(M1HW_KEYS_USB)))
# v4, files on the stick (docs/V4_USB_FILES.md): M1HW_FILES=1 — the stick gets a second partition UNO-FILES (hw/mkusb.sh,
# 256 MiB FAT32, type Basic Data) whose unique GUID is generated here once per build and goes both into the variant's
# variant.conf (UNO_FILES_GUID=, mkusb reads it) and into the usb PD (meta.py --files); M1HW_FILES_GUID=<uuid> fixes it
M1HW_FILES   ?= 0
m1hw_files   := $(and $(m1hw_live),$(filter 1,$(M1HW_FILES)))
ifeq ($(origin M1HW_FILES_GUID),undefined)
M1HW_FILES_GUID := $(if $(m1hw_files),$(shell python3 -I -c 'import uuid; print(uuid.uuid4())'))
endif
M1HW_KEYS_BROKER ?= 0
m1hw_keys_broker := $(and $(m1hw_keys),$(filter 1,$(M1HW_KEYS_BROKER)))
# M1HW_FILES_BROKER=1 (with M1HW_FILES=1): the UFL1 ring to the broker (a broker.elf with bk_files_base; docs/V4_USB_FILES.md step 5)
M1HW_FILES_BROKER ?= 0
M1HW_KEYS_ON ?= link +ok
m1hw_keys_line = p o k a z h i spc t a b l i c u ret alt-shift g j r f semicolon b spc n f comma k b w e ret
m1hw_keys_check = $(if $(m1hw_keys),grep -a -E '^KEYS\|' $(1)/com2.log | head -12; \
	grep -a -q -E '^KEYS\|line: pokazhi tablicu' $(1)/com2.log && grep -a -q -E '^KEYS\|line: покажи таблицу' $(1)/com2.log \
	&& grep -a -q -E '^KEYS\|from: $(if $(m1hw_keys_usb),i8042 0 bytes$(comma) usb [1-9],i8042 [1-9][0-9]* bytes$(comma) usb 0)' $(1)/com2.log \
	|| { echo "[v-live] the typed lines are not in $(1)/com2.log: FAIL"; exit 1; }; \
	echo "[v-live] keyboard ($(if $(m1hw_keys_usb),USB,i8042)): «pokazhi tablicu» and «покажи таблицу» typed: PASS"$(if $(m1hw_keys_broker),; \
	grep -a -E '^kbd: ' $(1)/serial.log | head -6; \
	grep -a -q -E '^kbd: say pokazhi tablicu' $(1)/serial.log && grep -a -q -E '^kbd: say покажи таблицу' $(1)/serial.log \
	&& grep -a -q -E '^> pokazhi tablicu' $(2) && grep -a -q -E '^ +UNO SPARK DEVICE +RU' $(2) \
	|| { echo "[v-live] the broker did not take the lines (its 'kbd: say' in $(1)/serial.log$(comma) the chat on $(2)): FAIL"; exit 1; }; \
	echo "[v-live] the broker's chat: both lines said$(comma) «pokazhi tablicu» on its screen$(comma) layout RU: PASS"))
M1HW_VAR     ?= $(if $(m1hw_live),v-live,m1-s$(M1HW_TESTS)$(if $(m1s_bench),-bench))
# the directory m1-sel4 builds into for these flags (M1S_OUT with M1S_HW=1 and M1S_TESTS=M1HW_TESTS)
m1hw_inst_dir = $(if $(filter-out 0,$(shell echo $$(( $(M1HW_TESTS) & 1024 )))),-inst)$(if $(filter 0,$(M1S_AB_LINK)),-nolink)
# the installer (1024) always asks on hardware (M1S_KBD=1): its directories end in -kbd (out/m1v-hw1536-inst-win-kbd)
M1HW_OUT     := $(ROOT)/out/m1v-hw$(if $(filter-out 32,$(M1HW_TESTS)),$(M1HW_TESTS))$(m1hw_inst_dir)$(m1s_win_dir)$(if $(filter-out 0,$(shell echo $$(( $(M1HW_TESTS) & 1024 )))),-kbd)$(if $(m1hw_live),-live)$(if $(m1hw_keys),-keys$(if $(filter 1,$(M1HW_KEYS_BROKER)),b))$(if $(and $(m1hw_live),$(strip $(M1HW_NIC))),-nic)$(if $(m1hw_files),-files)$(m1s_bench_dir)
# stand 64: its R3 cycles (M1S_R3_CYCLES; 5 as the VT-x runs of docs/M1_VTX.md), the screen it must show
M1HW_R3_CYCLES ?= 5
# stand 64: its R5 cycles (M1S_R5_CYCLES) and whether their RESTOREs are lazy (M1S_LAZY); the wake against Firecracker
# (docs/X1_G1_HW.md p. 2) is M1HW_R5_CYCLES=50 M1HW_LAZY=1: "UCTL|TIME r5 wake" p50/p90/max, pinned on the screen
M1HW_R5_CYCLES ?= 5
M1HW_LAZY    ?= 1
# the console of the plain cell VMM, the service VM's r5 and the manager off the wake's path (M1S_QUIET_WAKE,
# docs/X1_G1_HW.md days 2-3): on in the window's image,
# as in a release image, whose kernel has no debug console at all; 0 = its lines at once, as before
M1HW_QUIET_WAKE ?= 1
m1hw_svm      = $(call m1hw_bit,64)
m1hw_inst     = $(call m1hw_bit,1024)
# the installer (1536, docs/INSTALLER_KEYBOARD.md): its screen asks; the rehearsal answers M1HW_KBD_KEYS when the
# question is on the screen (scripts/hw/rehearse.py --type-on) and waits for the end screen. M1HW_KBD_ANSWER: erase
# (s t e r e t ret) or ru (c n t h t n m ret): INSTALLED; other (x ret) or esc: NOT ERASED
M1HW_KBD_ANSWER ?= erase
m1hw_keys_erase = s t e r e t ret
m1hw_keys_ru    = c n t h t n m ret
m1hw_keys_other = x ret
m1hw_keys_esc   = esc
M1HW_KBD_KEYS ?= $(m1hw_keys_$(M1HW_KBD_ANSWER))
m1hw_kbd_erase = $(filter erase ru,$(M1HW_KBD_ANSWER))
M1HW_EXPECT  ?= $(if $(m1s_bench),M1 PASS[\s\S]*RESULT bench: PASS,$(if $(m1hw_live),UNO SPARK DEVICE[\s\S]*boot +ok[\s\S]*link +ok[\s\S]*dhcp +ok[\s\S]*gateway +(ok|connecting|error 3[0-79]),$(if $(m1hw_inst),$(if $(m1hw_kbd_erase),INSTALLED[\s\S]*REMOVE THE STICK AND RESTART,NOT ERASED[\s\S]*REMOVE THE STICK),$(if $(m1hw_svm),M1 PASS[\s\S]*RESULT svm: PASS[\s\S]*RESULT engine: PASS$(if $(M1S_HAS_CELLALL),[\s\S]*RESULT cellall: PASS)$(if $(M1S_HAS_FORK64),[\s\S]*RESULT fork: PASS)$(if $(M1S_HAS_NODE),[\s\S]*RESULT svm-node: PASS),M1 PASS))))
M1HW_PORT    ?= 0x2f8
M1HW_TIMEOUT ?= 1200
# more options of scripts/hw/rehearse.py, e.g. the IOMMU rehearsal (QEMU q35 with an emulated VT-d, DMAR in ACPI as on the
# server; OVMF puts the framebuffer at 0x80000000 there):
#   make m1-hw M1HW_FB_PADDR=0x80000000 M1HW_VAR=m1-s32-q35
#   make hw-rehearsal-m1 M1HW_VAR=m1-s32-q35 M1HW_REH_OPTS='--machine q35,kernel-irqchip=split --mem 2G --no-fb-shim' HW_QEMU='-device intel-iommu'
M1HW_REH_OPTS ?=
m1hw_bit      = $(filter-out 0,$(shell echo $$(( $(M1HW_TESTS) & $(1) ))))
m1hw_fork_steps = $(if $(filter 1,$(M1HW_QUIET_WAKE)),svm_fork_quiet,svm_fork)
M1HW_STEPS   ?= $(subst $(space),$(comma),$(strip $(if $(m1s_bench),scripts/m1/steps/svm_bench.json,$(if $(m1hw_live),scripts/m1/steps/live.json) $(if $(call m1hw_bit,1),scripts/m1/steps/cells.json) \
	$(if $(call m1hw_bit,2),scripts/m1/steps/vm.json) $(if $(call m1hw_bit,4),scripts/m1/steps/ctl.json scripts/m1/steps/ctl13.json) \
	$(if $(call m1hw_bit,32),scripts/m1/steps/snap.json scripts/m1/steps/snap_fork.json scripts/m1/steps/snap_end.json) $(if $(call m1hw_bit,64),scripts/m1/steps/svm.json scripts/m1/steps/svm_engine.json $(if $(M1S_HAS_CELLALL),scripts/m1/steps/svm_cellall.json) $(if $(M1S_HAS_FORK64),scripts/m1/steps/$(m1hw_fork_steps).json) $(if $(M1S_HAS_NODE),scripts/m1/steps/svm_node.json)) \
	$(if $(call m1hw_bit,128),scripts/m1/steps/pause.json) \
	$(if $(m1hw_inst),$(if $(filter pci,$(M1S_NVME_WINDOW)),scripts/m1/steps/nvme_window.json) scripts/m1/steps/nvme_ro.json \
	scripts/m1/steps/install_kbd$(if $(filter-out erase,$(M1HW_KBD_ANSWER)),_$(M1HW_KBD_ANSWER)).json))))
# the options of rehearse.py for the installer: a USB keyboard next to the stick, the keys once the question is up
m1hw_kbd_reh  = $(if $(m1hw_inst),--type-on 'TYPE STERET' --type '$(M1HW_KBD_KEYS)')$(if $(m1hw_live), --font $(M1HW_LIVE_FONT) --canvas)$(if $(m1hw_keys), --type-on '$(M1HW_KEYS_ON)' --type '$(m1hw_keys_line)')
# v-live after its rehearsal (COM2: the kernel's console; serial.log: COM1, the broker's): the link of the wanted kind,
# the broker's steps, its device key from the loader (the stick's \\uno\\device.key, DEVICE_KEY.md §2a), with LIVE=2 the
# broker's own screen line from the fbinfo page, and nothing of a disk anywhere (no blk_driver, no NVMe, no A/B: the friend's disk is never touched)
# (the patterns in variables of their own: their commas and the unbalanced "\(" inside $(if ...) split the call and leave
# it unterminated — "make usb-rehearsal M1HW_LIVE=1" stopped at parse time, 27.11, found by E2)
m1hw_live_link_re = USBNET\|link up, MAC [0-9a-f:]+ \(($(M1HW_LIVE_KIND)),
m1hw_live_screen_re = screen: [0-9]+x[0-9]+ pitch [0-9]+ at window\+[0-9]+ KiB, .*\(fbinfo\)
m1hw_live_check = $(if $(m1hw_live),grep -a -E -q '$(m1hw_live_link_re)' $(1)/com2.log \
	|| { echo "[v-live] no link of kind $(M1HW_LIVE_KIND) in $(1)/com2.log: FAIL"; exit 1; }; \
	grep -a -E '^step ' $(1)/serial.log | head -12; \
	grep -a -q 'device line: .*(key from the loader)' $(1)/serial.log \
	|| { echo "[v-live] the broker has no device key from the loader (the stick's \\uno\\device.key): FAIL"; exit 1; }; \
	$(if $(filter 2,$(M1HW_LIVE)),grep -a -E '$(m1hw_live_screen_re)' $(1)/serial.log | head -1 | grep . \
	|| { echo "[v-live] the broker did not take the loader's framebuffer (no screen: ... (fbinfo) line): FAIL"; exit 1; };) \
	! grep -a -E 'blk_driver|NVMe|nvme|MGR\|TEST (nvme|ab|install)' $(1)/com2.log | head -3 | grep . \
	|| { echo "[v-live] a disk driver or the A/B flow ran: FAIL"; exit 1; }; echo "[v-live] link $(M1HW_LIVE_KIND)$(comma) no disk: PASS")
# (rehearse.py --attach usb: the stick's own xhci0 — the kbd PD takes the first xHCI, as the laptop's port next to the stick)
m1hw_kbd_qemu = $(if $(m1hw_inst),-device qemu-xhci$(comma)id=kbdxhci -device usb-kbd$(comma)bus=kbdxhci.0)
m1hw_kbd_qemu_usb = $(if $(or $(m1hw_inst),$(m1hw_keys_usb)),-device usb-kbd$(comma)bus=xhci0.0)
M1HW_WORK    := $(HW_BUILD)/rehearsal/$(M1HW_VAR)

m1hw_note_ctl = manager, VMM cells, controller; seL4 debug console on $(M1HW_PORT); result: 'M1 PASS' in large characters and the controller's CTL|RESULT line on the screen
m1hw_note_inst = the installer (NVMe through the PCI window, USB keyboard); seL4 debug console on $(M1HW_PORT); the screen asks for STERET and Enter before it erases the disk, then INSTALLED or NOT ERASED or INSTALL FAILED in large characters (drawn by the manager)
m1hw_note_live = v-live: the manager with no tests, the USB network (xHCI through the PCI window, CDC-ECM/RNDIS) and Spark's broker, which draws its page on the boot loader's framebuffer (boot, link, dhcp, gateway, code, the pairing code, the gateway's frames); no disk is touched; seL4 debug console on $(M1HW_PORT), the broker's on COM1
m1hw_note_bench = the per-client bench (docs/BENCH_PER_CLIENT.md): manager, service VM, M1S_BENCH=$(M1S_BENCH) VMs with the Spark gateway agent booted one after another until the manager refuses a CREATE (the ceiling), idle, calls, spin, DESTROY; seL4 debug console on $(M1HW_PORT); result: 'M1 PASS', the BENCH summary rows and RESULT bench on the screen (drawn by the manager)
m1hw_note_svm = manager, service VM (uno-ctl, rings R2-R5, the engine with uno-backend and MMDS), VM cells; seL4 debug console on $(M1HW_PORT); result: 'M1 PASS' in large characters and the service VM's RESULT svm and RESULT engine lines on the screen (drawn by the manager)

.PHONY: m1-hw hw-rehearsal-m1
m1-hw:
	$(MAKE) --no-print-directory m1-sel4 M1S_VTX=1 M1S_HW=1 M1S_TCG=0 M1S_TESTS=$(M1HW_TESTS) $(if $(m1hw_live),M1S_LIVE=$(M1HW_LIVE) M1S_USBNET=1 M1S_BROKER=1 M1S_USB_WINDOW=pci M1HW_AUTORESET_S=0 "M1S_NIC=$(M1HW_NIC)") $(if $(m1hw_keys),M1S_KEYS=1 M1S_KEYS_BROKER=$(M1HW_KEYS_BROKER)) $(if $(m1hw_files),M1S_FILES=$(M1HW_FILES_GUID) M1S_FILES_BROKER=$(M1HW_FILES_BROKER)) $(if $(m1hw_svm),M1S_R3_CYCLES=$(M1HW_R3_CYCLES) M1S_R5_CYCLES=$(M1HW_R5_CYCLES) M1S_LAZY=$(M1HW_LAZY) M1S_QUIET_WAKE=$(M1HW_QUIET_WAKE))
	hw/mkvariant.sh $(M1HW_VAR) $(M1HW_OUT)/sel4_32.elf $(M1HW_OUT)/loader.img $(HW_STAGE) --video $(HW_VIDEO) \
		--args 'console_port=$(M1HW_PORT) debug_port=$(M1HW_PORT)' --autoreset $(M1HW_AUTORESET_S) $(if $(m1hw_files),--files-guid $(M1HW_FILES_GUID)) \
		--note "$(if $(m1hw_live),$(m1hw_note_live),M1 stand $(M1HW_TESTS) on VT-x (gap 1.1, docs/M1_HW.md): $(if $(m1s_bench),$(m1hw_note_bench),$(if $(m1hw_inst),$(m1hw_note_inst),$(if $(m1hw_svm),$(m1hw_note_svm),$(m1hw_note_ctl)))))"

hw-rehearsal-m1:
	@test -d $(HW_STAGE)/$(M1HW_VAR) || { echo "no $(HW_STAGE)/$(M1HW_VAR): run 'make m1-hw' first"; exit 1; }
	@mkdir -p $(M1HW_WORK) && rm -f $(M1HW_WORK)/com2.log
	python3 -I scripts/hw/rehearse.py --variant-dir $(HW_STAGE)/$(M1HW_VAR) --work $(M1HW_WORK) \
		--out $(HW_OUT) --expect '$(M1HW_EXPECT)' --fail 'M1 FAIL|REHEARSAL: the fallback' \
		--timeout $(M1HW_TIMEOUT) $(M1HW_REH_OPTS) $(m1hw_kbd_reh) --extra '-serial file:$(M1HW_WORK)/com2.log $(m1hw_kbd_qemu) $(HW_QEMU)'
	python3 -I scripts/hw/m1_log_check.py --log $(M1HW_WORK)/com2.log --steps $(M1HW_STEPS)

# The watchdog in QEMU (docs/TCO_WATCHDOG.md §4): a variant built with M1HW_TCO=0x660:2:0xfed1c000 and
# M1HW_TCO_STOP_S, booted on q35 (ICH9) by scripts/hw/tco_qemu.py: reloads hold the machine for STOP_S seconds,
# then it resets on time; the control run with the chipset's NO_REBOOT strap must not reset.
TCO_QEMU_OPTS ?=
.PHONY: hw-tco-qemu
hw-tco-qemu:
	@test -d $(HW_STAGE)/$(M1HW_VAR) || { echo "no $(HW_STAGE)/$(M1HW_VAR): run 'make m1-hw M1HW_TCO=…' first"; exit 1; }
	python3 -I scripts/hw/tco_qemu.py --variant-dir $(HW_STAGE)/$(M1HW_VAR) --work $(M1HW_WORK)-tco $(TCO_QEMU_OPTS)

# ---- N0 (B): a USB stick of a hardware variant for a UEFI laptop ----
# make usb-image USB_VAR=m1-s64        hw/mkusb.sh on build/hw/stage/$(USB_VAR) -> out/usb/$(USB_VAR)-usb.img
# make usb-rehearsal USB_VAR=m1-s64 USB_ATTACH=usb|nvme|ahci|ide
#                                      boot the stick in QEMU+OVMF (nested KVM, NOT hardware) attached that way;
#                                      verdict from the screen (M1HW_EXPECT), then the COM2 log as hw-rehearsal-m1
USB_VAR      ?= $(M1HW_VAR)
USB_ATTACH   ?= usb
STICK_OUT    := $(ROOT)/out/usb
STICK_IMG    ?= $(STICK_OUT)/$(USB_VAR)-usb.img
USB_WORK     := $(HW_BUILD)/rehearsal/usb-$(USB_VAR)-$(USB_ATTACH)
USB_REH_OPTS ?= $(M1HW_REH_OPTS)

.PHONY: usb-image usb-rehearsal
usb-image:
	@test -d $(HW_STAGE)/$(USB_VAR) || { echo "no $(HW_STAGE)/$(USB_VAR): run 'make m1-hw M1HW_VAR=$(USB_VAR)' first"; exit 1; }
	@mkdir -p $(STICK_OUT)
	hw/mkusb.sh $(HW_STAGE)/$(USB_VAR) $(STICK_IMG)

usb-rehearsal:
	@test -f $(STICK_IMG) || { echo "no $(STICK_IMG): run 'make usb-image' first"; exit 1; }
	@mkdir -p $(USB_WORK) && rm -f $(USB_WORK)/com2.log
	python3 -I scripts/hw/rehearse.py --image $(STICK_IMG) --attach $(USB_ATTACH) --name $(USB_VAR)-$(USB_ATTACH) \
		--work $(USB_WORK) --out $(STICK_OUT) --expect '$(M1HW_EXPECT)' --fail 'M1 FAIL|REHEARSAL: the fallback' \
		--timeout $(M1HW_TIMEOUT) $(USB_REH_OPTS) $(m1hw_kbd_reh) --extra '-serial file:$(USB_WORK)/com2.log $(if $(filter usb,$(USB_ATTACH)),$(m1hw_kbd_qemu_usb),$(m1hw_kbd_qemu)) $(HW_QEMU)'
	python3 -I scripts/hw/m1_log_check.py --log $(USB_WORK)/com2.log --steps $(M1HW_STEPS)
	@$(call m1hw_live_check,$(USB_WORK))
	@$(call m1hw_keys_check,$(USB_WORK),$(STICK_OUT)/$(USB_VAR)-$(USB_ATTACH)-screen.txt)

# ---- P2: the VM manager gives a PCI device to VMs over uno-ctl, takes it back when they die ---------
# (docs/P2_REPORT.md) The M1 manager system on q35 behind amd-iommu with the passed-through device of
# the P1/P2 stand at 00:07.0. SDK: the P1 kernel (AMD-Vi) + the Microkit tool and capDL initializer
# with p2/patches (the manager gets IRQControl, the master IOSpace, its root CNode, untypeds over the
# BARs and the configuration ports). Cells: the M1 VMM with p1/passthrough.c + p1/msix.c (P1_CELL), with
# the guest deadline on VMEnter when the P1 kernel has it (P1_DEADLINE=1, as M1S_DEADLINE for M1).
# The test controller runs the passthrough scenario (manager/sel4/ctl, run_pt). Emulator, not hardware.
#   make p2-mgr          SDK -> build/p2m/sdk, system -> out/p2m/loader.img
#   make p2-mgr-run      boot, scenario scripts/p2/steps/mgr.json, then scripts/p2/check-mgr.py on the log
P2M_BUILD    := $(BUILD)/p2m
P2M_OUT      := $(ROOT)/out/p2m
P2M_SDK      := $(P2M_BUILD)/sdk
P2M_BDIR     := $(P2M_SDK)/board/$(M1S_SVM_BOARD)/debug
P2M_SYS      := $(P2M_BUILD)/sys-debug
P2M_IMG      := $(P2M_OUT)/loader.img
P2M_DISK     := $(P2M_OUT)/blk_storage
P2M_TIMEOUT  ?= 3000
# the AMD stand runs under TCG on any host (run_amd: -accel tcg): the cell VMMs add no_timer_check to the guest's
# command line as M1S_TCG=1 does (cell_vmm.c GUEST_CMDLINE_TCG), or the two guests resumed at once panic on the
# 8254 probe ("IO-APIC + timer doesn't work!"); 0 = without it
P2M_TCG      ?= 1
P2M_QEMU_DEV := -device amd-iommu,intremap=on,dma-remap=on -trace amdvi_page_fault -trace amdvi_ir_target_abort \
	-drive file=$(P2M_DISK),format=raw,if=none,id=pt \
	-device virtio-blk-pci,drive=pt,addr=0x7,disable-legacy=on,vectors=4,iommu_platform=on

.PHONY: p2-mgr p2-mgr-run p2-mgr-clean

p2-mgr: $(P2M_IMG)

$(P2M_BDIR)/elf/initialiser.elf: $(P1_KERNEL) scripts/m1/make-sdk.sh $(wildcard p1/patches/microkit/*.patch p2/patches/*/*.patch)
	M1S_WORK=$(P2M_BUILD) M1S_BOARD_SDK=$(P1_SDK) \
	M1S_TOOL_PATCHES="$(sort $(wildcard $(ROOT)/p1/patches/microkit/*.patch)) $(sort $(wildcard $(ROOT)/p2/patches/microkit/*.patch))" \
	M1S_RUST_SEL4_PATCHES="$(sort $(wildcard $(ROOT)/manager/patches/rust-sel4/*.patch $(ROOT)/p2/patches/rust-sel4/*.patch))" JOBS=$(JOBS) scripts/m1/make-sdk.sh debug

$(P2M_IMG): $(P2M_BDIR)/elf/initialiser.elf $(P1_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) FORCE
	@mkdir -p $(P2M_SYS) $(P2M_OUT)
	$(MAKE) -s -C $(P2M_SYS) -f $(ROOT)/manager/sys/m1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(P2M_SDK) MICROKIT_BOARD=$(M1S_SVM_BOARD) MICROKIT_CONFIG=debug BUILD_DIR=$(P2M_SYS) \
		LIBVMM=$(P1_LIBVMM) SDDF=$(P1_LIBVMM)/dep/sddf LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) M1_SRC=$(ROOT)/manager M1_ROOT=$(ROOT) \
		M1_SYSROOT=$(P2M_BUILD)/sysroot PYTHON=$(PYTHON_VENV) P2_PT=1 P1_SRC=$(ROOT)/p1 P2_SRC=$(ROOT)/p2 M1_CTL=1 \
		"M1_VMM_CFLAGS=$(if $(filter 1,$(P1_DEADLINE)),-DLIBVMM_SVM_DEADLINE) $(if $(filter 1,$(P2M_TCG)),-DCELL_QEMU_TCG)" \
		"M1_META_ARGS=--untyped 29,29 --tests 4 --ctl 0,0,0,0 --pt-dev 00:07.0 --pt-test 1" \
		> $(P2M_SYS)/build.log 2>&1 || { grep -E -A8 '^error|Error|error:' $(P2M_SYS)/build.log | head -60; exit 1; }
	@grep -E '^warning' -A6 $(P2M_SYS)/build.log | grep -v jobserver | head -40 || true
	cp $(P2M_SYS)/loader.img $@
	cp $(P2M_BDIR)/elf/sel4_32.elf $(P2M_OUT)/sel4_32.elf
	cp $(P2M_SYS)/report.txt $(P2M_OUT)/report.txt

p2-mgr-run:
	@test -f $(P2M_IMG) || { echo "no $(P2M_IMG): run 'make p2-mgr' first"; exit 1; }
	@rm -f $(P2M_DISK) && truncate -s 16M $(P2M_DISK)
	python3 -I scripts/m1/run.py --img $(P2M_IMG) --kernel $(P2M_OUT)/sel4_32.elf --cpu '$(M1S_CPU)' --mem $(M1S_MEM) \
		--machine q35 --steps scripts/p2/steps/mgr.json --timeout $(P2M_TIMEOUT) --log $(P2M_OUT)/run.log \
		--result $(P2M_OUT)/run.json -- $(P2M_QEMU_DEV); \
	rc=$$?; grep -a -E '(MGR|CTL)\|(RESULT|TEST|FAIL|PANIC|DEV|IOMMU)|P2G ' $(P2M_OUT)/run.log; \
	python3 -I scripts/p2/check-mgr.py $(P2M_OUT)/run.log $(P2M_DISK) || rc=1; exit $$rc

p2-mgr-clean:
	rm -rf $(P2M_BUILD) $(P2M_OUT)

# ---- P3: the same manager stand on Intel VT-x + VT-d (docs/P3_REPORT.md) ----------------------------
# Kernel: the X1 kernel (x86_64_generic_vtx, VMEnter deadline) + KernelVTDIntRemap (vtx/0015) +
# KernelVTDGuestDMA (vtx/0017: guest RAM in 2 MiB frames in the device's domain). Tool and initializer
# as P2. Cells: libvmm's VMX backend (the X1 tree) + p1/patches/libvmm; the device's MSI-X entries in
# the remappable format (-DP1_VTD_IR). QEMU: the patched build/qemu-vtd (make vtd-qemu), q35 with
# kernel-irqchip=split, intel-iommu (intremap, caching mode), KVM with nested VT-x. Emulator, NOT hardware.
#   make p3-mgr          SDK -> build/p3/m/sdk, system -> out/p3/loader.img
#   make p3-mgr-run      boot, scenario P3_STEPS, then scripts/p3/check-mgr.py on the log
P3_BUILD     := $(BUILD)/p3
P3_OUT       := $(ROOT)/out/p3
P3_BOARD     := x86_64_generic_vtx
P3_KSDK      := $(P3_BUILD)/x1/sdk
P3_KERNEL    := $(P3_KSDK)/board/$(P3_BOARD)/debug/elf/sel4_32.elf
P3_SDK       := $(P3_BUILD)/m/sdk
P3_BDIR      := $(P3_SDK)/board/$(P3_BOARD)/debug
P3_LIBVMM    := $(P3_BUILD)/libvmm
P3_SYS       := $(P3_BUILD)/sys-debug
P3_IMG       := $(P3_OUT)/loader.img
P3_DISK      := $(P3_OUT)/blk_storage
P3_TIMEOUT   ?= 3000
P3_STEPS     ?= scripts/p3/steps/mgr.json
P3_QEMU      := $(BUILD)/qemu-vtd/install/bin/qemu-system-x86_64
# the stand's BARs (probed on this QEMU command line; edu at 00:06.0 is part of that layout, the manager
# refuses the disk if its BARs are elsewhere): virtio-blk 00:07.0 BAR4 registers -> guest
# 0x40070000, BAR1 MSI-X table -> VMM 0x30000000
P3_PT_BARS   := 4:0xFEBFC000:14:0x40070000:0,1:0xFEB84000:12:0x30000000:1
P3_PT_CFLAGS := -DP1_VTD_IR -DP1_PT_BAR_PADDR=0xFEBFC000ull -DP1_MSIX_PADDR=0xFEB84000ull
P3_QEMU_DEV  := -device intel-iommu,intremap=on,caching-mode=on -device edu,addr=0x6 \
	-drive file=$(P3_DISK),format=raw,if=none,id=pt \
	-device virtio-blk-pci,drive=pt,addr=0x7,disable-legacy=on,vectors=4,iommu_platform=on

.PHONY: p3-mgr p3-mgr-run p3-mgr-clean

p3-mgr: $(P3_IMG)

$(P3_KERNEL): $(wildcard kernel-patches/svm/*.patch kernel-patches/vtx/*.patch) scripts/x1/make-sdk.sh
	X1_BUILD=$(P3_BUILD)/x1 X1_DEADLINE=1 X1_KOPTS="-DKernelVTDIntRemap=ON -DKernelVTDGuestDMA=ON" \
		JOBS=$(JOBS) scripts/x1/make-sdk.sh debug

$(P3_BDIR)/elf/initialiser.elf: $(P3_KERNEL) scripts/m1/make-sdk.sh $(wildcard p1/patches/microkit/*.patch p2/patches/*/*.patch)
	M1S_WORK=$(P3_BUILD)/m M1S_BOARD_SDK=$(P3_KSDK) M1S_BOARD=$(P3_BOARD) \
	M1S_TOOL_PATCHES="$(sort $(wildcard $(ROOT)/p1/patches/microkit/*.patch)) $(sort $(wildcard $(ROOT)/p2/patches/microkit/*.patch))" \
	M1S_RUST_SEL4_PATCHES="$(sort $(wildcard $(ROOT)/manager/patches/rust-sel4/*.patch $(ROOT)/p2/patches/rust-sel4/*.patch))" JOBS=$(JOBS) scripts/m1/make-sdk.sh debug

$(P3_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch p1/patches/libvmm/*.patch) \
		scripts/v5/prepare-libvmm.sh scripts/x1/prepare-libvmm.sh
	scripts/x1/prepare-libvmm.sh $(P3_LIBVMM)
	git -C $(P3_LIBVMM) -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date \
		$(ROOT)/p1/patches/libvmm/*.patch
	touch $@

$(P3_IMG): $(P3_BDIR)/elf/initialiser.elf $(P3_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) FORCE
	@mkdir -p $(P3_SYS) $(P3_OUT)
	$(MAKE) -s -C $(P3_SYS) -f $(ROOT)/manager/sys/m1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(P3_SDK) MICROKIT_BOARD=$(P3_BOARD) MICROKIT_CONFIG=debug BUILD_DIR=$(P3_SYS) \
		LIBVMM=$(P3_LIBVMM) SDDF=$(P3_LIBVMM)/dep/sddf LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) M1_SRC=$(ROOT)/manager M1_ROOT=$(ROOT) \
		M1_SYSROOT=$(P3_BUILD)/m/sysroot PYTHON=$(PYTHON_VENV) P2_PT=1 P1_SRC=$(ROOT)/p1 P2_SRC=$(ROOT)/p2 M1_CTL=1 \
		M1_MGR_FEATURES=vt-d "P2_PT_CFLAGS=$(P3_PT_CFLAGS)" "M1_VMM_CFLAGS=-DLIBVMM_VMX_DEADLINE" \
		"M1_META_ARGS=--untyped 29,29 --tests 4 --ctl 0,0,0,0 --pt-dev 00:07.0 --pt-bars $(P3_PT_BARS) --pt-test 1" \
		> $(P3_SYS)/build.log 2>&1 || { grep -E -A8 '^error|Error|error:' $(P3_SYS)/build.log | head -60; exit 1; }
	@grep -E '^warning' -A6 $(P3_SYS)/build.log | grep -v jobserver | head -40 || true
	cp $(P3_SYS)/loader.img $@
	cp $(P3_BDIR)/elf/sel4_32.elf $(P3_OUT)/sel4_32.elf
	cp $(P3_SYS)/report.txt $(P3_OUT)/report.txt

p3-mgr-run:
	@test -f $(P3_IMG) || { echo "no $(P3_IMG): run 'make p3-mgr' first"; exit 1; }
	@test -x $(P3_QEMU) || { echo "no $(P3_QEMU): run 'make vtd-qemu' first"; exit 1; }
	@rm -f $(P3_DISK) && truncate -s 16M $(P3_DISK)
	python3 -I scripts/m1/run.py --img $(P3_IMG) --kernel $(P3_OUT)/sel4_32.elf --cpu host,+vmx --mem $(M1S_MEM) \
		--machine q35,kernel-irqchip=split --accel kvm --qemu $(P3_QEMU) \
		--steps $(P3_STEPS) --timeout $(P3_TIMEOUT) --log $(P3_OUT)/run.log --result $(P3_OUT)/run.json -- $(P3_QEMU_DEV); \
	rc=$$?; grep -a -E '(MGR|CTL)\|(RESULT|TEST|FAIL|PANIC|DEV|IOMMU)|P2G ' $(P3_OUT)/run.log; \
	python3 -I scripts/p3/check-mgr.py $(P3_OUT)/run.log $(P3_DISK) || rc=1; exit $$rc

p3-mgr-clean:
	rm -rf $(P3_BUILD) $(P3_OUT)

# ---- S1: memory snapshots on x86 (AMD SVM), docs/S1_X86_SNAPSHOT_DESIGN.md, docs/S1_REPORT.md ----
# The V5a stand (Linux guest on our SVM kernel, virtio via sDDF) with a VMM that saves and restores
# the whole guest: VCPU + device models + guest RAM, eagerly or lazily (pages on the first nested
# page fault). The snapshot store is a host file mapped into the machine (QEMU ivshmem-plain), so a
# snapshot survives QEMU: hibernate in one instance, wake in a new one, clone = copy of the file.
# QEMU TCG -cpu EPYC,+svm,+npt, debug kernel. Emulation, NOT hardware.
#   make s1             SDK -> build/s1/sdk (V5a kernel + patched Microkit tool + x86 capDL initialiser),
#                       libvmm -> build/s1/libvmm (V5a + s1/patches/libvmm), image -> out/s1/loader.img
#   make s1-run         boot, workload, sleep/wake in place (eager, lazy), hibernate -> new instance
#                       eager -> new instance lazy -> two clones from one snapshot; checks after each wake
#   make s1-cycles      S1_CYCLES hibernate -> wake-in-a-new-instance cycles (eager/lazy alternating),
#                       data checks after every cycle
#   make s1-shell       interactive console (Ctrl-] h/s/x/e/l/p: snapshot commands; Ctrl-A x quits QEMU)
#   make s1-clean       remove build/s1 and out/s1
S1_BUILD     := $(BUILD)/s1
S1_OUT       := $(ROOT)/out/s1
S1_CONFIG    := debug
S1_SDK       := $(S1_BUILD)/sdk
S1_BOARD     := x86_64_generic_svm
S1_BDIR      := $(S1_SDK)/board/$(S1_BOARD)/$(S1_CONFIG)
S1_LIBVMM    := $(S1_BUILD)/libvmm
S1_SYS       := $(S1_BUILD)/sys-$(S1_CONFIG)
S1_IMG       := $(S1_OUT)/loader.img
S1_CPU       ?= EPYC,+svm,+npt
S1_TIMEOUT   ?= 3600
S1_CYCLES    ?= 100
S1_CFLAGS    ?=
# CPU profile of the guest (cpuprof/profiles, docs/SNAPSHOT_CPU_PROFILE.md): the build default; a VM may
# get another one known to the VMM through the control page (scripts/s1/s1_run.py --profile)
S1_CPU_PROFILE ?= amd-zen4-v1
S1_RUN_ARGS  ?=
# 1 (default, as V5_DEADLINE): kernel KernelX86SVMDeadline + libvmm 0007, guest deadlines ride on VMEnter
# (in host TSC: the S1 libvmm patch subtracts the guest's TSC offset); 0: through the sDDF timer driver
S1_DEADLINE  ?= 1
# 1 (default; S5, docs/SNAPSHOT_CPU_PROFILE.md step 3): kernel KernelX86SVMTSCRatio (kernel-patches/svm/0014): a
# snapshot wakes on a host with another TSC rate if the CPU has TscRateMsr (TCG: make s5-svm's test QEMU)
S1_TSC_RATIO ?= 1
S1_SDK_KOPTS := $(if $(filter 1,$(S1_DEADLINE)),-DKernelX86SVMDeadline=ON) $(if $(filter 1,$(S1_TSC_RATIO)),-DKernelX86SVMTSCRatio=ON)
S1_KSTAMP    := $(S1_BUILD)/.kernel-deadline-$(S1_DEADLINE)-tsc-$(S1_TSC_RATIO)
override S1_CFLAGS += $(if $(filter 1,$(S1_DEADLINE)),-DLIBVMM_SVM_DEADLINE)

.PHONY: s1 s1-run s1-cycles s1-shell s1-clean

s1: $(S1_IMG)

$(S1_KSTAMP):
	@mkdir -p $(S1_BUILD) && rm -f $(S1_BUILD)/.kernel-deadline-* && touch $@

$(S1_BDIR)/elf/initialiser.elf: scripts/s1/make-sdk.sh scripts/v5/make-sdk.sh $(wildcard kernel-patches/svm/*.patch) \
		$(wildcard s1/patches/microkit/*.patch) scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES) $(S1_KSTAMP)
	SDK_KOPTS="$(S1_SDK_KOPTS)" JOBS=$(JOBS) scripts/s1/make-sdk.sh $(S1_CONFIG)

$(S1_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s1/*.patch) \
		scripts/v5/prepare-libvmm.sh scripts/s1/prepare-libvmm.sh
	scripts/s1/prepare-libvmm.sh $(S1_LIBVMM)
	@touch $@

$(S1_IMG): $(S1_BDIR)/elf/initialiser.elf $(S1_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s1/*.py s1/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(S1_SYS) $(S1_OUT)
	$(MAKE) -s -C $(S1_SYS) -f $(ROOT)/s1/s1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S1_SDK) MICROKIT_BOARD=$(S1_BOARD) MICROKIT_CONFIG=$(S1_CONFIG) BUILD_DIR=$(S1_SYS) \
		UNO_CPU_PROFILE=$(S1_CPU_PROFILE) \
		LIBVMM=$(S1_LIBVMM) SDDF=$(S1_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"S1_CFLAGS=$(S1_CFLAGS)" > $(S1_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(S1_SYS)/build.log | head -60; exit 1; }
	cp $(S1_SYS)/loader.img $@
	cp $(S1_BDIR)/elf/sel4_32.elf $(S1_OUT)/sel4_32.elf
	cp $(S1_SYS)/report.txt $(S1_OUT)/report.txt
	@ls -la $@

s1-run:
	@test -f $(S1_IMG) || { echo "no $(S1_IMG): run 'make s1' first"; exit 1; }
	python3 -I scripts/s1/s1_run.py --img $(S1_IMG) --kernel $(S1_OUT)/sel4_32.elf --cpu '$(S1_CPU)' \
		--out $(S1_OUT)/run --mkdisk '$(SDDF)/tools/mkvirtdisk' --timeout $(S1_TIMEOUT) scenario $(S1_RUN_ARGS)

s1-cycles:
	@test -f $(S1_IMG) || { echo "no $(S1_IMG): run 'make s1' first"; exit 1; }
	python3 -I scripts/s1/s1_run.py --img $(S1_IMG) --kernel $(S1_OUT)/sel4_32.elf --cpu '$(S1_CPU)' \
		--out $(S1_OUT)/cycles --mkdisk '$(SDDF)/tools/mkvirtdisk' --timeout $(S1_TIMEOUT) cycles --cycles $(S1_CYCLES) $(S1_RUN_ARGS)

s1-shell:
	@test -f $(S1_IMG) || { echo "no $(S1_IMG): run 'make s1' first"; exit 1; }
	python3 -I scripts/s1/s1_run.py --img $(S1_IMG) --kernel $(S1_OUT)/sel4_32.elf --cpu '$(S1_CPU)' \
		--out $(S1_OUT)/shell --mkdisk '$(SDDF)/tools/mkvirtdisk' shell $(S1_RUN_ARGS)

s1-clean:
	rm -rf $(S1_BUILD) $(S1_OUT)

# ---- S2: memory snapshots on Intel VT-x, docs/S2_REPORT.md ----------------------------------------
# S1 for VMX: the X1 stand (Linux guest on our VMX kernel, virtio via sDDF) with the S1 snapshot store,
# format and lazy restore, and a VMX VCPU record (VMCS fields, GPRs, XSAVE image, CR2, syscall MSRs,
# TSC offset; kernel-patches/vtx/0014, option KernelX86VTXSnapshot). QEMU + KVM with nested VT-x
# (-accel kvm -cpu host,+vmx), debug kernel. Emulator (nested), NOT hardware.
#   make s2             SDK -> build/s2/sdk (X1 kernel + KernelX86VTXSnapshot, patched Microkit tool,
#                       x86 capDL initialiser), libvmm -> build/s2/libvmm (X1 + s1 + s2 patches),
#                       image -> out/s2/loader.img
#   make s2-run         as s1-run (in place eager/lazy, new instance eager/lazy, clones B and C) +
#                       negative tests incl. a snapshot of the SVM VMM and format version 2; the guest
#                       also runs a process that computes all the time (--fp-busy: live FPU state)
#   make s2-cycles      S2_CYCLES hibernate -> wake-in-a-new-instance cycles (eager/lazy alternating)
#   make s2-shell       interactive console (Ctrl-] h/s/x/e/l/p; Ctrl-A x quits QEMU)
#   make s2-identical   kernels without the option (X1/G1 VMX, SVM, Spark) byte for byte with and without vtx/0014
#   make s2-mutants     VMMs that drop one part of the VCPU state on restore (S2_CFLAGS=-DS2_MUTANT_NO_FPU,
#                       NO_KGSBASE, NO_TSC_OFFSET, NO_CR2), images in out/s2/mutants: s2-run must FAIL with each
#   make s2-clean       remove build/s2 and out/s2
#   S2_DEADLINE=1       (default; S3, docs/S3_REPORT.md) guest deadlines on VMEnter: kernel with
#                       KernelX86VTXDeadline (vtx/0013), VMM with -DLIBVMM_VMX_DEADLINE (s2/patches/libvmm/0002:
#                       x1/0009 with the deadline translated by the TSC offset); s2-run/s2-cycles also check
#                       after every wake that the guest's timer runs on VMEnter deadlines (0 timer WriteVMCS).
#                       S2_DEADLINE=0: the VMM writes the VMX-preemption timer (as S2 before S3), in
#                       build/s2-nodl, out/s2-nodl
S2_DEADLINE  ?= 1
S2_DLSFX     := $(if $(filter 1,$(S2_DEADLINE)),,-nodl)
S2_BUILD     := $(BUILD)/s2$(S2_DLSFX)
S2_OUT       := $(ROOT)/out/s2$(S2_DLSFX)
S2_CONFIG    := debug
S2_SDK       := $(S2_BUILD)/sdk
S2_BOARD     := x86_64_generic_vtx
S2_BDIR      := $(S2_SDK)/board/$(S2_BOARD)/$(S2_CONFIG)
S2_LIBVMM    := $(S2_BUILD)/libvmm
S2_SYS       := $(S2_BUILD)/sys-$(S2_CONFIG)
S2_IMG       := $(S2_OUT)/loader.img
S2_ACCEL     ?= kvm
S2_CPU       ?= host,+vmx
S2_TIMEOUT   ?= 3600
S2_CYCLES    ?= 20
S2_CFLAGS    ?=
S2_CPU_PROFILE ?= intel-bdw-v1
S2_RUN_ARGS  ?=
S2_TAG       ?=
S2_PORTS     ?= 42450-42599
S2_PY        := UNO_VMM_PORT_RANGE=$(S2_PORTS) python3 -I scripts/s1/s1_run.py --img $(S2_IMG) \
	--kernel $(S2_OUT)/sel4_32.elf --accel $(S2_ACCEL) --cpu '$(S2_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' \
	$(if $(filter 1,$(S2_DEADLINE)),--vmx-deadline)

.PHONY: s2 s2-run s2-cycles s2-shell s2-identical s2-mutants s2-clean

s2: $(S2_IMG)

$(S2_BDIR)/elf/initialiser.elf: scripts/s2/make-sdk.sh scripts/x1/make-sdk.sh \
		$(wildcard kernel-patches/svm/*.patch kernel-patches/vtx/*.patch s1/patches/microkit/*.patch) \
		scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES)
	S2_BUILD=$(S2_BUILD) S2_DEADLINE=$(S2_DEADLINE) JOBS=$(JOBS) scripts/s2/make-sdk.sh $(S2_CONFIG)

$(S2_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch \
		s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s2/patches/libvmm/*.patch s5/patches/libvmm/s2/*.patch) scripts/x1/prepare-libvmm.sh scripts/s2/prepare-libvmm.sh
	scripts/s2/prepare-libvmm.sh $(S2_LIBVMM)
	@touch $@

$(S2_IMG): $(S2_BDIR)/elf/initialiser.elf $(S2_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s1/*.py s2/*.c s2/*.h s2/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(S2_SYS) $(S2_OUT)
	$(MAKE) -s -C $(S2_SYS) -f $(ROOT)/s2/s2.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S2_SDK) MICROKIT_BOARD=$(S2_BOARD) MICROKIT_CONFIG=$(S2_CONFIG) BUILD_DIR=$(S2_SYS) \
		UNO_CPU_PROFILE=$(S2_CPU_PROFILE) \
		LIBVMM=$(S2_LIBVMM) SDDF=$(S2_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 S2_SRC=$(ROOT)/s2 \
		LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"S2_CFLAGS=$(S2_CFLAGS) $(if $(filter 1,$(S2_DEADLINE)),-DLIBVMM_VMX_DEADLINE)" > $(S2_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(S2_SYS)/build.log | head -60; exit 1; }
	cp $(S2_SYS)/loader.img $@
	cp $(S2_BDIR)/elf/sel4_32.elf $(S2_OUT)/sel4_32.elf
	cp $(S2_SYS)/report.txt $(S2_OUT)/report.txt
	@ls -la $@

s2-run:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/run$(S2_TAG) --timeout $(S2_TIMEOUT) --fp-busy --neg-extra scenario $(S2_RUN_ARGS)

s2-cycles:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/cycles$(S2_TAG) --timeout $(S2_TIMEOUT) --fp-busy cycles --cycles $(S2_CYCLES) $(S2_RUN_ARGS)

s2-shell:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/shell shell $(S2_RUN_ARGS)

s2-identical:
	JOBS=$(JOBS) scripts/s2/check-identical.sh $(S2_BUILD)/identical

# ---- S4: CPU profiles of the guest, snapshot format 1.1 (docs/SNAPSHOT_CPU_PROFILE.md) ---------------
# The S1/S2/S3 VMMs show the guest a CPU profile (cpuprof/profiles; S1_/S2_/S3_CPU_PROFILE = the build's
# default, s1_run.py --profile = another known one per VM) instead of the host's CPUID; a snapshot names
# its profile, a restore on a host that does not cover it is refused (CPU_PROFILE_UNSUPPORTED).
#   make s2-cpuid        test (a): the guest's CPUID and /proc/cpuinfo are the same under several QEMU -cpu
#                        models (S2_CPUID_CPUS, ';'-separated), whose CPUIDs differ
#   make s2-neg-profile  only the CPU profile negative tests, on the snapshot an s2-run left in out/s2/run
#   make s4-mutants      the restore without the host coverage check: s2-neg-profile must FAIL
#   make s1-cpuid        test (a) on S1 (TCG, AMD models)
#                        The third model is a named QEMU one the host fully has: Broadwell-v4 for intel-bdw-v1, Haswell-v4
#                        for intel-hsw-v1 (on a Haswell host QEMU/KVM silently drops ADX/SMAP/RDSEED/PREFETCHW of
#                        Broadwell-v4: a Broadwell signature with Haswell features, a CPU no node has)
#   S2_RUN_ARGS=--neg-uncovered intel-bdw-v1   (s2-run, s2-neg-profile, s3-run, s3-negative) on a host that does
#                        not cover intel-bdw-v1 (Haswell): the Broadwell+ node's snapshot refused on restore and boot
S2_CPUID_MODEL ?= $(if $(filter intel-hsw-v1,$(S2_CPU_PROFILE)),Haswell-v4,Broadwell-v4)
S2_CPUID_CPUS ?= host,+vmx;host,+vmx,family=6,model=86,stepping=3,host-cache-info=on,model-id=UnoTest,phys-bits=42;$(S2_CPUID_MODEL),+vmx,+ss,+vme,+pdpe1gb
S1_CPUID_CPUS ?= EPYC,+svm,+npt;EPYC-Rome,+svm,+npt,model-id=UnoTest
.PHONY: s2-cpuid s2-neg-profile s4-mutants s1-cpuid

s2-cpuid:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/cpuid$(S2_TAG) --timeout $(S2_TIMEOUT) --cpuid-cpus '$(S2_CPUID_CPUS)' cpuid $(S2_RUN_ARGS)

s2-neg-profile:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/run$(S2_TAG) --timeout $(S2_TIMEOUT) negative --neg-profile-only $(S2_RUN_ARGS)

s4-mutants:
	S2_OUT_BASE=$(S2_OUT) S2_TAG=$(S2_TAG) JOBS=$(JOBS) scripts/s4/mutants.sh

s1-cpuid:
	@test -f $(S1_IMG) || { echo "no $(S1_IMG): run 'make s1' first"; exit 1; }
	UNO_VMM_PORT_RANGE=$(S2_PORTS) python3 -I scripts/s1/s1_run.py --img $(S1_IMG) --kernel $(S1_OUT)/sel4_32.elf \
		--cpu '$(S1_CPU)' --out $(S1_OUT)/cpuid --mkdisk '$(SDDF)/tools/mkvirtdisk' --timeout $(S1_TIMEOUT) \
		--cpuid-cpus '$(S1_CPUID_CPUS)' cpuid $(S1_RUN_ARGS)

s2-mutants:
	S2_DEADLINE=$(S2_DEADLINE) S2_OUT_BASE=$(S2_OUT) JOBS=$(JOBS) scripts/s2/mutants.sh

s2-clean:
	rm -rf $(S2_BUILD) $(S2_OUT)

# ---- S3: snapshots of a guest with several VCPUs on Intel VT-x, docs/S3_REPORT.md ------------------
# S2 on the X2 VMM for VT-x (one VMM thread per VCPU, threads on several host cores): every VCPU is
# stopped (parked on its own thread, which saves its registers), then local APICs, SMP state (started,
# halted, waiting for a SIPI, allowed, INIT/SIPI/NMI pending), devices and RAM go into the S1 store; a
# restore puts all back and lets no VCPU into the guest before every one has its registers and TSC
# offset. Guest deadlines on VMEnter (KernelX86VTXDeadline). QEMU + KVM with nested VT-x, debug
# kernel: emulator (nested), NOT hardware.
#   make s3             SDK -> build/s3-n<nodes>/sdk (X1 kernel + KernelX86VTXSnapshot + SMP, Microkit tool
#                       with x2 + s1 patches, x86 capDL initialiser), libvmm -> build/s3/libvmm (X2-vmx tree
#                       + s3 patches), image -> out/s3/v<vcpus>n<nodes>/loader.img
#   make s3-run         s2-run with the SMP checks after every wake (CPUs online, load + timer interrupts
#                       on each, TSC across CPUs), a CPU switched off for some snapshots and on again after
#                       the wake, and a snapshot with another VCPU count refused
#   make s3-cycles      S3_CYCLES hibernate -> wake-in-a-new-instance cycles (every third with a CPU off)
#   make s3-shell       interactive console (Ctrl-] h/s/x/e/l/p; Ctrl-A x quits QEMU)
#   make s3-mutants     VMMs that lose one part of the SMP state on restore (scripts/s3/mutants.sh)
#   make s3-clean       remove build/s3* and out/s3
#   S3_VCPUS=N          guest VCPUs (default 2; 1..8)
#   S3_NODES=M          host cores of the seL4 kernel and QEMU -smp (default S3_VCPUS); VCPU v's thread on
#                       core v mod M (S3_VCPU_CPUS overrides, as X2V_VCPU_CPUS); PAUSE exits + yield when M < N
S3_VCPUS     ?= 2
S3_NODES     ?= $(S3_VCPUS)
S3_BUILD     := $(BUILD)/s3-n$(S3_NODES)
S3_OUT       ?= $(ROOT)/out/s3/v$(S3_VCPUS)n$(S3_NODES)
S3_CONFIG    := debug
S3_SDK       := $(S3_BUILD)/sdk
S3_BOARD     := x86_64_generic_vtx
S3_BDIR      := $(S3_SDK)/board/$(S3_BOARD)/$(S3_CONFIG)
S3_LIBVMM    := $(BUILD)/s3/libvmm
S3_SYS       := $(S3_BUILD)/sys-v$(S3_VCPUS)-$(S3_CONFIG)
S3_IMG       := $(S3_OUT)/loader.img
S3_VCPU_CPUS ?= $(if $(filter 1,$(S3_NODES)),,$(shell seq -s, 1 $$(($(S3_NODES) - 1))))
S3_PAUSE_YIELD ?= $(shell [ $(S3_NODES) -lt $(S3_VCPUS) ] && echo 1 || echo 0)
S3_ACCEL     ?= kvm
S3_CPU       ?= host,+vmx
S3_TIMEOUT   ?= 5400
S3_CYCLES    ?= 20
S3_CFLAGS    ?=
S3_CPU_PROFILE ?= intel-bdw-v1
S3_RUN_ARGS  ?=
S3_TAG       ?=
S3_PORTS     ?= 42450-42599
S3_PY        := UNO_VMM_PORT_RANGE=$(S3_PORTS) python3 -I scripts/s1/s1_run.py --img $(S3_IMG) \
	--kernel $(S3_OUT)/sel4_32.elf --accel $(S3_ACCEL) --cpu '$(S3_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' \
	--vmx-deadline --smp $(S3_NODES) --vcpus $(S3_VCPUS)

.PHONY: s3 s3-run s3-cycles s3-negative s3-shell s3-mutants s3-clean

s3: $(S3_IMG)

$(S3_BDIR)/elf/initialiser.elf: scripts/s2/make-sdk.sh scripts/x1/make-sdk.sh \
		$(wildcard kernel-patches/svm/*.patch kernel-patches/vtx/*.patch s1/patches/microkit/*.patch x2/patches/microkit/*.patch) \
		scripts/linux/spark-patches/SHA256SUMS $(SPARK_KPATCHES)
	S2_BUILD=$(S3_BUILD) S2_DEADLINE=1 S2_MK_PATCH_DIRS='x2/patches/microkit s1/patches/microkit' \
		SDK_KOPTS='-DKernelMaxNumNodes=$(S3_NODES) -DKernelNumDomains=1' JOBS=$(JOBS) scripts/s2/make-sdk.sh $(S3_CONFIG)

$(S3_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x1/patches/libvmm/*.patch \
		x2/patches/libvmm/*.patch x2/patches/libvmm-vmx/*.patch s3/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s3/*.patch) \
		scripts/v5/prepare-libvmm.sh scripts/x2/prepare-libvmm.sh scripts/s3/prepare-libvmm.sh
	scripts/s3/prepare-libvmm.sh $(S3_LIBVMM)
	@touch $@

$(S3_IMG): $(S3_BDIR)/elf/initialiser.elf $(S3_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s2/*.h s3/*.c s3/*.h s3/*.py s3/*.mk x2/guest/*.c) v0/guest/net_client_init FORCE
	@mkdir -p $(S3_SYS) $(S3_OUT)
	$(MAKE) -s -C $(S3_SYS) -f $(ROOT)/s3/s3.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S3_SDK) MICROKIT_BOARD=$(S3_BOARD) MICROKIT_CONFIG=$(S3_CONFIG) BUILD_DIR=$(S3_SYS) \
		UNO_CPU_PROFILE=$(S3_CPU_PROFILE) \
		LIBVMM=$(S3_LIBVMM) SDDF=$(S3_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 S2_SRC=$(ROOT)/s2 S3_SRC=$(ROOT)/s3 \
		X2_SRC=$(ROOT)/x2 LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		S3_VCPUS=$(S3_VCPUS) S3_VCPU_CPUS=$(S3_VCPU_CPUS) \
		"S3_CFLAGS=$(S3_CFLAGS) -DLIBVMM_VMX_DEADLINE $(if $(filter 1,$(S3_PAUSE_YIELD)),-DX2_PAUSE_YIELD)" \
		> $(S3_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(S3_SYS)/build.log | head -60; exit 1; }
	cp $(S3_SYS)/loader.img $@
	cp $(S3_BDIR)/elf/sel4_32.elf $(S3_OUT)/sel4_32.elf
	cp $(S3_SYS)/report.txt $(S3_OUT)/report.txt
	@ls -la $@

s3-run:
	@test -f $(S3_IMG) || { echo "no $(S3_IMG): run 'make s3' first"; exit 1; }
	$(S3_PY) --out $(S3_OUT)/run$(S3_TAG) --timeout $(S3_TIMEOUT) --fp-busy --neg-extra scenario $(S3_RUN_ARGS)

s3-cycles:
	@test -f $(S3_IMG) || { echo "no $(S3_IMG): run 'make s3' first"; exit 1; }
	$(S3_PY) --out $(S3_OUT)/cycles$(S3_TAG) --timeout $(S3_TIMEOUT) --fp-busy cycles --cycles $(S3_CYCLES) $(S3_RUN_ARGS)

# only the negative tests, on the snapshot an earlier s3-run left (e.g. after changing the refusal paths)
s3-negative:
	@test -f $(S3_OUT)/run$(S3_TAG)/snap-A.bin || { echo "no snapshot of an s3-run: run 'make s3-run' first"; exit 1; }
	$(S3_PY) --out $(S3_OUT)/run$(S3_TAG) --timeout 1200 --neg-extra negative $(S3_RUN_ARGS)

s3-shell:
	@test -f $(S3_IMG) || { echo "no $(S3_IMG): run 'make s3' first"; exit 1; }
	$(S3_PY) --out $(S3_OUT)/shell shell $(S3_RUN_ARGS)

s3-mutants:
	S3_VCPUS=$(S3_VCPUS) S3_NODES=$(S3_NODES) S3_OUT_BASE=$(S3_OUT) JOBS=$(JOBS) scripts/s3/mutants.sh

s3-clean:
	rm -rf $(BUILD)/s3 $(BUILD)/s3-n* $(ROOT)/out/s3

# ---- S5: guest TSC scaling for snapshots on a host with another TSC rate (docs/SNAPSHOT_CPU_PROFILE.md step 3) ----
# Kernel: kernel-patches/svm/0014 (KernelX86SVMTSCRatio, the TSC_RATIO MSR) and vtx/0019 (KernelX86VTXTSCScaling,
# the VMCS TSC multiplier), both default OFF; on in the S1 (S1_TSC_RATIO=1) and S2/S3 (scripts/s2/make-sdk.sh) SDKs.
# VMM: s1/snapshot_profile.c (ratio, range, refusal), s5/patches/libvmm (scaled guest TSC, deadlines in host ticks).
#   make s5-qemu        the test QEMU (scripts/s5/build-qemu.sh -> build/qemu-tsc): under TCG the TSC ticks at
#                       -cpu ...,tsc-frequency=HZ, and +tsc-scale gives the AMD TSC_RATIO MSR (TscRateMsr)
#   make s5-svm         S1 (TCG, nested SVM; needs make s1): the guest boots on a host at S5_TSC_BASE Hz and
#                       wakes in turn on hosts at S5_FACTORS x that (eager/lazy alternating, one in-place wake),
#                       checks after each (+ the guest clock's rate over S5_RATE_S s, +-2 %), then refusals: a
#                       host without TscRateMsr, a ratio beyond the hardware's
#   make s5-mutants     VMMs with the ratio not written into the VCPU (S5_MUTANT_NO_TSC_RATIO) / deadlines that
#                       ignore the ratio (LIBVMM_MUTANT_TSC_DEADLINE_NO_RATIO): s5-svm must fail with each
#   make s5-vmx         S2 (KVM, nested VT-x; needs make s2): the stand's CPU (Broadwell) has no VT-x TSC
#                       scaling, and KVM there refuses any other tsc-frequency: boot, then refusals (the snapshot's
#                       rate x1.3 in its header, a ratio beyond the multiplier's). On a host whose KVM scales the TSC
#                       (Intel Skylake-SP and later): S5_VMX_BASE=2000000000 S5_VMX_FACTORS=1.1,0.9,1.3,0.7,1.005 - the
#                       same chain of hosts as s5-svm; the host without scaling is -cpu ...,-vmx-tsc-scaling
#   make s5-identical   kernels built without the two options are byte-identical (release), scripts/s5/check-identical.sh
#   make s5-unit        the scaling arithmetic of the libvmm patch against 128-bit division (host, scripts/s5/tsc_math_test.c)
S5_QEMU      := $(BUILD)/qemu-tsc/install/bin/qemu-system-x86_64
S5_TSC_BASE  ?= 2000000000
S5_FACTORS   ?= 1.1,0.9,1.3,0.7,1.005
S5_RATE_S    ?= 20
S5_RUN_ARGS  ?=
S5_TIMEOUT   ?= 5400
S5_VMX_BASE  ?= 0
S5_VMX_FACTORS ?=

.PHONY: s5-qemu s5-svm s5-mutants s5-vmx s5-identical s5-unit

s5-qemu: $(S5_QEMU)

$(S5_QEMU): scripts/s5/build-qemu.sh scripts/s5/qemu-tsc-ratio.patch
	JOBS=$(JOBS) scripts/s5/build-qemu.sh

s5-svm: $(S5_QEMU)
	@test -f $(S1_IMG) || { echo "no $(S1_IMG): run 'make s1' first"; exit 1; }
	UNO_VMM_PORT_RANGE=$(S2_PORTS) python3 -I scripts/s1/s1_run.py --qemu $(S5_QEMU) --img $(S1_IMG) \
		--kernel $(S1_OUT)/sel4_32.elf --cpu '$(S1_CPU)' --out $(S1_OUT)/tsc --mkdisk '$(SDDF)/tools/mkvirtdisk' \
		--timeout $(S5_TIMEOUT) --tsc-base $(S5_TSC_BASE) --tsc-factors '$(S5_FACTORS)' --tsc-rate-s $(S5_RATE_S) \
		tsc $(S5_RUN_ARGS)

s5-mutants: $(S5_QEMU)
	JOBS=$(JOBS) scripts/s5/mutants.sh

s5-vmx:
	@test -f $(S2_IMG) || { echo "no $(S2_IMG): run 'make s2' first"; exit 1; }
	$(S2_PY) --out $(S2_OUT)/tsc$(S2_TAG) --timeout $(S2_TIMEOUT) --tsc-base $(S5_VMX_BASE) --tsc-factors '$(S5_VMX_FACTORS)' \
		--tsc-scale-flag '' --tsc-noscale-flag ',-vmx-tsc-scaling' --tsc-rate-s $(S5_RATE_S) tsc $(S5_RUN_ARGS)

s5-identical:
	JOBS=$(JOBS) scripts/s5/check-identical.sh $(BUILD)/s5-identical

# the scaling arithmetic of s5/patches/libvmm (cut out of the prepared S1 libvmm tree) against 128-bit division (host)
s5-unit: $(S1_LIBVMM)/.patched
	@mkdir -p $(BUILD)/s5-unit
	sed -n '/^static inline uint64_t tsc_scale/,/^static inline uint64_t tsc_deadline_to_host/p' \
		$(S1_LIBVMM)/src/arch/x86_64/guest_time.c | sed '$$d' > $(BUILD)/s5-unit/tsc_math.inc
	cc -O2 -Wall -Werror -I$(BUILD)/s5-unit -o $(BUILD)/s5-unit/tsc_math_test scripts/s5/tsc_math_test.c
	$(BUILD)/s5-unit/tsc_math_test

# ---- M2: the VM manager changes the vCPUs of a running VM (uno-ctl 1.1 SET_VCPUS; docs/M2_REPORT.md) ----
#   make m2-check       make m1-test, then the manager stand with the M2 script (M1S_TESTS=8) built and run
#                       M2_RUNS times (default 2): a guest with 4 possible vCPUs created by the manager over
#                       uno-ctl, SET_VCPUS 1 -> 2 -> 4 -> 2 -> 1 each confirmed by the guest (nproc, a load with a
#                       checksum on every online CPU) and by the event, SET_VCPUS above possible refused, 100
#                       up/down cycles (M1S_M2), destroy with parked vCPUs and in the middle of a change;
#                       afterwards every guest line is checked (scripts/m1/m2_console_check.py).
#                       QEMU TCG, one host core: emulator, not hardware. Summary: out/m1s/m2/summary.txt
M2_RUNS    ?= 2
M2_TIMEOUT ?= 7200
.PHONY: m2-check
m2-check:
	@mkdir -p $(M1S_OUT)/m2 && : > $(M1S_OUT)/m2/summary.txt
	$(MAKE) --no-print-directory m1-test
	$(MAKE) --no-print-directory m1-sel4 M1S_TESTS=8
	@fails=0; for i in $$(seq 1 $(M2_RUNS)); do \
		t0=$$(date +%s); \
		if $(MAKE) --no-print-directory m1-sel4-run M1S_TESTS=8 M1S_TIMEOUT=$(M2_TIMEOUT) > $(M1S_OUT)/m2/run$$i.out 2>&1; \
		then r=PASS; else r=FAIL; fails=$$((fails + 1)); fi; \
		cp $(M1S_OUT)/run.log $(M1S_OUT)/m2/console$$i.log; \
		python3 -I scripts/m1/m2_console_check.py $(M1S_OUT)/m2/console$$i.log > $(M1S_OUT)/m2/guest$$i.txt || \
			{ [ $$r = FAIL ] || fails=$$((fails + 1)); r=FAIL; }; \
		echo "M2CHECK run $$i/$(M2_RUNS) $$r in $$(( $$(date +%s) - t0 )) s; $$(head -1 $(M1S_OUT)/m2/guest$$i.txt)" | tee -a $(M1S_OUT)/m2/summary.txt; \
		grep -a -E 'CTL\|(RESULT|TEST) m2|M2 VCPUS [0-9]+ applied' $(M1S_OUT)/m2/console$$i.log | sed "s/^/  [$$i] /" >> $(M1S_OUT)/m2/summary.txt; \
	done; \
	echo "---- summary (QEMU TCG emulation, not hardware) ----"; grep -E '^M2CHECK|RESULT m2' $(M1S_OUT)/m2/summary.txt; \
	if [ $$fails -eq 0 ]; then echo "M2CHECK: PASS"; else echo "M2CHECK: FAIL ($$fails of $(M2_RUNS) runs)"; exit 1; fi

# ---- B3: guest RAM resized without a reboot on seL4 (uno-ctl SET_MEM_MAX, virtio-mem; docs/B3_REPORT.md) ----
# The M1 stand (the manager on seL4, QEMU TCG -cpu EPYC,+svm,+npt, debug kernel; emulation, NOT hardware) with
# the virtio-mem VMM image (manager/sys/cell_mem.mk) and the controller's B3 script (manager/sel4/ctl/src/b3.rs).
#   make b3-check       model tests, then the checks (growth, shrink, refusals, cycles under load, a stubborn guest,
#                       a guest without the driver, destroy during a change) B3_RUNS times, each followed by
#                       scripts/b3/console_check.py; summary in out/m1s/b3/summary.txt
#   make b3-time        +1, +4, +16 GiB and back on a guest that boots with 1 GiB (QEMU -m 23G, an 18 GiB pool)
#   make b3-big         gap 4.3: VMs created with a large boot RAM (B3B_SIZES, default 2, 4 and 16 GiB: one stand
#                       each) see all of it (the guest's agent: System RAM, MemTotal; the part above 3 GiB at 4 GiB
#                       is written and read back), then SET_MEM_MAX up to possible and back, half way and back;
#                       scripts/b3/console_check.py --big after each; summary in out/m1s/b3/big-summary.txt
#   make b3-plain       gap 4.3 without virtio-mem: per B3P_SIZES (default 4+2 and 2+4 GiB) one stand M1S_TESTS=24
#                       (the M2 script, short, then B3 script 3): a VM on the plain VMM image and one on the SMP VMM
#                       image boot with that RAM, their init checks it (UNO_GUEST RAM ... ok: System RAM, the part
#                       above 3 GiB at 4 GiB, MemTotal), then the ACPI button / SET_VCPUS 1 -> 2; out/m1s/b3/plain-summary.txt
B3_RUNS      ?= 1
B3_TIMEOUT   ?= 10800
# 8G: QEMU pc puts 3 GiB below 4 GiB and the rest above; the two 2 GiB untypeds (B3_UNTYPED) need 4 GiB above
# 4 GiB plus room at the top, where the seL4 kernel puts the root server's objects
B3_MEM       ?= 8G
B3_UNTYPED   ?= 31,31
B3_ARGS      ?= 0,512,2048,10
B3T_MEM      ?= 23G
B3T_UNTYPED  ?= 33,32,32,31
B3T_ARGS     ?= 1,1024,17408,0
# boot MiB:possible MiB:QEMU -m:untypeds, one stand each (QEMU pc: 3 GiB below 4 GiB, the untypeds above, room on top)
B3B_SIZES    ?= 2048:2560:8G:31,31 4096:5120:12G:32,31 16384:16896:23G:33,32,32,31
# plain VMM MiB:SMP VMM MiB, one stand each (QEMU -m 12G, untypeds 32,31: a 6 GiB pool)
B3P_SIZES    ?= 4096:2048 2048:4096
# ---------------------------------------------------------------------------------------------------
# V13: uno-ctl 1.3 in the cell VMMs (docs/V13_VMM_REPORT.md).
#   make v13-filter-test   the frame filter's host test (v13/test_frame_filter.c, gcc of this machine)
#   The stand itself: make m1-sel4 && make m1-sel4-run (M1S_TESTS with 4: scripts/m1/steps/ctl13.json).
V13_OUT      := $(BUILD)/v13

$(V13_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s1/*.patch \
		d1/patches/libvmm/*.patch v13/patches/libvmm/*.patch) scripts/v5/prepare-libvmm.sh scripts/s1/prepare-libvmm.sh \
		scripts/d1/prepare-libvmm.sh scripts/v13/prepare-libvmm.sh
	scripts/v13/prepare-libvmm.sh $(V13_LIBVMM)
	@touch $@

.PHONY: v13-filter-test
v13-filter-test:
	@mkdir -p $(V13_OUT)
	cc -O1 -g -Wall -Werror -I v13 -o $(V13_OUT)/test_frame_filter v13/test_frame_filter.c v13/frame_filter.c
	$(V13_OUT)/test_frame_filter

.PHONY: b3-check b3-time b3-big b3-plain

$(B3_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s1/*.patch \
		d1/patches/libvmm/*.patch v13/patches/libvmm/*.patch b3/patches/libvmm/*.patch) scripts/v5/prepare-libvmm.sh scripts/s1/prepare-libvmm.sh \
		scripts/d1/prepare-libvmm.sh scripts/v13/prepare-libvmm.sh scripts/b3/prepare-libvmm.sh
	scripts/b3/prepare-libvmm.sh $(B3_LIBVMM)
	@touch $@

# CELLALL's libvmm tree (scripts/cellall/prepare-libvmm.sh, docs/CELL_VMM_ALL.md §2): every patch dir it reads
$(CELLALL_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch x2/patches/libvmm/*.patch \
		x2/patches/libvmm-amd/*.patch cellall/patches/libvmm/*.patch cellall/patches/libvmm-time/*.patch \
		s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch d1/patches/libvmm/*.patch v13/patches/libvmm/*.patch \
		b3/patches/libvmm/*.patch) scripts/v5/prepare-libvmm.sh scripts/cellall/prepare-libvmm.sh
	scripts/cellall/prepare-libvmm.sh $(CELLALL_LIBVMM)
	@touch $@

.PHONY: cellall-libvmm
cellall-libvmm: $(CELLALL_LIBVMM)/.patched

b3-check:
	@mkdir -p $(M1S_OUT)/b3 && : > $(M1S_OUT)/b3/summary.txt
	$(MAKE) --no-print-directory m1-test
	$(MAKE) --no-print-directory m1-sel4 M1S_TESTS=16 M1S_UNTYPED=$(B3_UNTYPED) M1S_B3=$(B3_ARGS)
	@fails=0; for i in $$(seq 1 $(B3_RUNS)); do \
		t0=$$(date +%s); \
		if $(MAKE) --no-print-directory m1-sel4-run M1S_TESTS=16 M1S_B3=$(B3_ARGS) M1S_MEM=$(B3_MEM) M1S_TIMEOUT=$(B3_TIMEOUT) \
			> $(M1S_OUT)/b3/run$$i.out 2>&1; then r=PASS; else r=FAIL; fails=$$((fails + 1)); fi; \
		cp $(M1S_OUT)/run.log $(M1S_OUT)/b3/console$$i.log; \
		python3 -I scripts/b3/console_check.py $(M1S_OUT)/b3/console$$i.log > $(M1S_OUT)/b3/guest$$i.txt || \
			{ [ $$r = FAIL ] || fails=$$((fails + 1)); r=FAIL; }; \
		echo "B3CHECK run $$i/$(B3_RUNS) $$r in $$(( $$(date +%s) - t0 )) s; $$(head -1 $(M1S_OUT)/b3/guest$$i.txt)" | tee -a $(M1S_OUT)/b3/summary.txt; \
		grep -a -E 'CTL\|(RESULT|TEST) b3' $(M1S_OUT)/b3/console$$i.log | sed "s/^/  [$$i] /" >> $(M1S_OUT)/b3/summary.txt; \
	done; \
	echo "---- summary (QEMU TCG emulation, not hardware) ----"; grep -E '^B3CHECK|RESULT b3' $(M1S_OUT)/b3/summary.txt; \
	if [ $$fails -eq 0 ]; then echo "B3CHECK: PASS"; else echo "B3CHECK: FAIL ($$fails of $(B3_RUNS) runs)"; exit 1; fi

b3-time:
	@mkdir -p $(M1S_OUT)/b3
	$(MAKE) --no-print-directory m1-sel4 M1S_TESTS=16 M1S_UNTYPED=$(B3T_UNTYPED) M1S_B3=$(B3T_ARGS)
	@r=PASS; $(MAKE) --no-print-directory m1-sel4-run M1S_TESTS=16 M1S_B3=$(B3T_ARGS) M1S_MEM=$(B3T_MEM) M1S_TIMEOUT=$(B3_TIMEOUT) \
		> $(M1S_OUT)/b3/time.out 2>&1 || r=FAIL; \
	cp $(M1S_OUT)/run.log $(M1S_OUT)/b3/time-console.log; \
	python3 -I scripts/b3/console_check.py --timings --min-grow 16384 $(M1S_OUT)/b3/time-console.log > $(M1S_OUT)/b3/time-guest.txt || r=FAIL; \
	echo "---- B3 timings (QEMU TCG emulation, not hardware) ----"; \
	grep -a -E 'CTL\|(RESULT|TEST) b3|MGR\|INVENTORY' $(M1S_OUT)/b3/time-console.log; cat $(M1S_OUT)/b3/time-guest.txt; \
	echo "B3TIME: $$r"; [ $$r = PASS ]

b3-big:
	@mkdir -p $(M1S_OUT)/b3 && : > $(M1S_OUT)/b3/big-summary.txt
	@fails=0; for sz in $(B3B_SIZES); do \
		boot=$${sz%%:*}; rest=$${sz#*:}; possible=$${rest%%:*}; rest=$${rest#*:}; mem=$${rest%%:*}; untyped=$${rest#*:}; \
		t0=$$(date +%s); r=PASS; \
		$(MAKE) --no-print-directory m1-sel4 M1S_TESTS=16 M1S_UNTYPED=$$untyped M1S_B3=2,$$boot,$$possible,0 \
			> $(M1S_OUT)/b3/big-$$boot.build 2>&1 || { r=FAIL; tail -20 $(M1S_OUT)/b3/big-$$boot.build; }; \
		[ $$r = FAIL ] || $(MAKE) --no-print-directory m1-sel4-run M1S_TESTS=16 M1S_B3=2,$$boot,$$possible,0 M1S_MEM=$$mem \
			M1S_TIMEOUT=$(B3_TIMEOUT) > $(M1S_OUT)/b3/big-$$boot.out 2>&1 || r=FAIL; \
		cp $(M1S_OUT)/run.log $(M1S_OUT)/b3/big-$$boot-console.log 2>/dev/null; \
		python3 -I scripts/b3/console_check.py --big $$boot --min-grow $$((possible - boot)) \
			$(M1S_OUT)/b3/big-$$boot-console.log > $(M1S_OUT)/b3/big-$$boot-guest.txt || r=FAIL; \
		[ $$r = PASS ] || fails=$$((fails + 1)); \
		echo "B3BIG boot $$boot MiB, possible $$possible MiB (QEMU -m $$mem): $$r in $$(( $$(date +%s) - t0 )) s; $$(head -1 $(M1S_OUT)/b3/big-$$boot-guest.txt)" \
			| tee -a $(M1S_OUT)/b3/big-summary.txt; \
		grep -a -E 'CTL\|(RESULT|TEST) b3|B3: guest boots|B3G\[m0\] BOOTRAM' $(M1S_OUT)/b3/big-$$boot-console.log | sed "s/^/  [$$boot] /" \
			>> $(M1S_OUT)/b3/big-summary.txt; \
	done; \
	echo "---- summary (QEMU TCG emulation, not hardware) ----"; cat $(M1S_OUT)/b3/big-summary.txt; \
	if [ $$fails -eq 0 ]; then echo "B3BIG: PASS"; else echo "B3BIG: FAIL ($$fails of $(words $(B3B_SIZES)) sizes)"; exit 1; fi

b3-plain:
	@mkdir -p $(M1S_OUT)/b3 && : > $(M1S_OUT)/b3/plain-summary.txt
	@fails=0; for sz in $(B3P_SIZES); do \
		plain=$${sz%%:*}; smp=$${sz#*:}; t0=$$(date +%s); r=PASS; \
		$(MAKE) --no-print-directory m1-sel4 M1S_TESTS=24 M1S_M2=4,2 M1S_UNTYPED=32,31 M1S_B3=3,$$plain,$$smp,0 \
			> $(M1S_OUT)/b3/plain-$$plain.build 2>&1 || { r=FAIL; tail -20 $(M1S_OUT)/b3/plain-$$plain.build; }; \
		[ $$r = FAIL ] || $(MAKE) --no-print-directory m1-sel4-run M1S_TESTS=24 M1S_M2=4,2 M1S_B3=3,$$plain,$$smp,0 M1S_MEM=12G \
			M1S_TIMEOUT=$(B3_TIMEOUT) > $(M1S_OUT)/b3/plain-$$plain.out 2>&1 || r=FAIL; \
		cp $(M1S_OUT)/run.log $(M1S_OUT)/b3/plain-$$plain-console.log 2>/dev/null; \
		[ $$r = PASS ] || fails=$$((fails + 1)); \
		echo "B3PLAIN plain VMM $$plain MiB, SMP VMM $$smp MiB (QEMU -m 12G): $$r in $$(( $$(date +%s) - t0 )) s" | tee -a $(M1S_OUT)/b3/plain-summary.txt; \
		grep -a -E 'CTL\|(RESULT|TEST) (b3|m2)|vmm\|INFO: RAM: |UNO_GUEST RAM: ' $(M1S_OUT)/b3/plain-$$plain-console.log | sed "s/^/  [$$plain] /" \
			>> $(M1S_OUT)/b3/plain-summary.txt; \
	done; \
	echo "---- summary (QEMU TCG emulation, not hardware) ----"; cat $(M1S_OUT)/b3/plain-summary.txt; \
	if [ $$fails -eq 0 ]; then echo "B3PLAIN: PASS"; else echo "B3PLAIN: FAIL ($$fails of $(words $(B3P_SIZES)) stands)"; exit 1; fi

# ---- D1: devices of a VM — ACPI power-off/reboot, virtio-vsock + exec, virtio-mem (docs/D1_REPORT.md) ----
# The V5a stand (Linux guest on our SVM kernel, virtio via sDDF) with the D1 VMM (d1/), the S1 SDK (the
# patched Microkit tool lets the VMM map hot-plugged memory into its VM), libvmm = V5a + s1 + d1 patches,
# the D1 guest kernel (Linux 7.1 + vsock, balloon, virtio-mem, virtio-rng, vmgenid; scripts/d1/build-guest-
# kernel.sh, ~10 min with 4 jobs) and the exec agent in the initrd. QEMU TCG -cpu EPYC,+svm,+npt, debug
# kernel. Emulation, NOT hardware.
#   make d1-kernel      build the guest kernel -> build/d1/linux/bzImage (nice, D1_KJOBS=4 jobs)
#   make d1             SDK (S1's) + libvmm -> build/d1/libvmm + guest kernel + agent -> out/d1/loader.img
#   make d1-run         D1_PARTS (default: all = power vsock mem), one QEMU, result out/d1/run/result.json
#   make d1-shell       interactive console (Ctrl-] P/S/E/M: VMM commands; Ctrl-A x quits QEMU)
#   make d1-clean       remove build/d1 (but the guest kernel) and out/d1
D1_BUILD     := $(BUILD)/d1
D1_OUT       := $(ROOT)/out/d1
D1_LIBVMM    := $(D1_BUILD)/libvmm
D1_SYS       := $(D1_BUILD)/sys
D1_IMG       := $(D1_OUT)/loader.img
D1_LINUX     ?= $(D1_BUILD)/linux/bzImage
D1_AGENT     := $(D1_BUILD)/agent/uno-agent
D1_AGENT_OLD := $(D1_BUILD)/agent/uno-agent-old
D1_CPU       ?= EPYC,+svm,+npt
D1_PARTS     ?= all
D1_RUN_ARGS  ?=
D1_KJOBS     ?= 4
D1_CFLAGS    ?=
override D1_CFLAGS += $(if $(filter 1,$(S1_DEADLINE)),-DLIBVMM_SVM_DEADLINE)

.PHONY: d1 d1-kernel d1-run d1-shell d1-clean

d1: $(D1_IMG)

d1-kernel:
	JOBS=$(D1_KJOBS) scripts/d1/build-guest-kernel.sh $(D1_BUILD)/linux

$(D1_BUILD)/linux/bzImage: scripts/d1/build-guest-kernel.sh d1/guest/linux-d1.fragment $(wildcard d1/guest/patches/*.patch)
	JOBS=$(D1_KJOBS) scripts/d1/build-guest-kernel.sh $(D1_BUILD)/linux

$(D1_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s1/*.patch \
		d1/patches/libvmm/*.patch) scripts/v5/prepare-libvmm.sh scripts/s1/prepare-libvmm.sh scripts/d1/prepare-libvmm.sh
	scripts/d1/prepare-libvmm.sh $(D1_LIBVMM)
	@touch $@

$(D1_AGENT): d1/guest/uno-agent.c d1/identity_args.h
	@mkdir -p $(dir $@)
	gcc -static -Os -Wall -o $@ $<

# the pre-I1 agent (no UXI1) for U1 §7 item 6: /root/uno-agent-old in the U1 guest, started by the check instead of the real one
$(D1_AGENT_OLD): d1/guest/uno-agent.c d1/identity_args.h
	@mkdir -p $(dir $@)
	gcc -static -Os -Wall -DUNO_AGENT_PRE_I1 -o $@ $<

$(D1_IMG): $(S1_BDIR)/elf/initialiser.elf $(D1_LIBVMM)/.patched $(D1_LINUX) $(V5_INITRD) $(D1_AGENT) $(PYTHON_VENV) \
		$(wildcard d1/*.c d1/*.h d1/*.py d1/*.mk d1/*.dsl d1/guest/*_init) v0/guest/net_client_init FORCE
	@mkdir -p $(D1_SYS) $(D1_OUT)
	$(MAKE) -s -C $(D1_SYS) -f $(ROOT)/d1/d1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S1_SDK) MICROKIT_BOARD=$(S1_BOARD) MICROKIT_CONFIG=$(S1_CONFIG) BUILD_DIR=$(D1_SYS) \
		LIBVMM=$(D1_LIBVMM) SDDF=$(D1_LIBVMM)/dep/sddf D1_SRC=$(ROOT)/d1 LINUX=$(D1_LINUX) INITRD=$(V5_INITRD) \
		D1_AGENT=$(D1_AGENT) PYTHON=$(PYTHON_VENV) \
		"CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init $(ROOT)/d1/guest/uno_agent_init" \
		"D1_CFLAGS=$(D1_CFLAGS)" > $(D1_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(D1_SYS)/build.log | head -60; exit 1; }
	cp $(D1_SYS)/loader.img $@
	cp $(S1_BDIR)/elf/sel4_32.elf $(D1_OUT)/sel4_32.elf
	cp $(D1_SYS)/report.txt $(D1_OUT)/report.txt
	@ls -la $@

d1-run:
	@test -f $(D1_IMG) || { echo "no $(D1_IMG): run 'make d1' first"; exit 1; }
	python3 -I scripts/d1/d1_run.py --img $(D1_IMG) --kernel $(D1_OUT)/sel4_32.elf --cpu '$(D1_CPU)' \
		--disk $(D1_OUT)/blk_storage --mkdisk '$(SDDF)/tools/mkvirtdisk' --out $(D1_OUT)/run $(D1_RUN_ARGS) $(D1_PARTS)

d1-shell:
	@test -f $(D1_IMG) || { echo "no $(D1_IMG): run 'make d1' first"; exit 1; }
	@test -f $(D1_OUT)/blk_storage || $(SDDF)/tools/mkvirtdisk $(D1_OUT)/blk_storage 1 512 $(DISK_SIZE) GPT >/dev/null
	qemu-system-x86_64 -machine pc -accel tcg -cpu '$(D1_CPU)' -m size=2G -nographic -serial mon:stdio -vga none \
		-kernel $(D1_OUT)/sel4_32.elf -initrd $(D1_IMG) -drive file=$(D1_OUT)/blk_storage,format=raw,if=none,id=hd \
		-device virtio-blk-pci,drive=hd,addr=0x3.0 -device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0

d1-clean:
	rm -rf $(D1_LIBVMM) $(D1_SYS) $(D1_BUILD)/agent $(D1_OUT)

# ---- U1: one VMM with the S1 snapshots and the D1 devices (docs/U1_UNIFIED_VMM.md, CLONE_IDENTITY.md §7) ----
# The S1 stand (store, VMM-owned NPT, lazy restore, CPU profile; S1 SDK) with the D1 devices (ACPI power,
# virtio-vsock + exec/identity agent, virtio-mem, virtio-rng; libvmm = D1's tree, D1 guest kernel, agent in
# the initrd): a clone woken from a snapshot gets its own identity. QEMU TCG -cpu EPYC,+svm,+npt, debug
# kernel. Emulation, NOT hardware.
#   make u1-prep        SDK (S1's) + libvmm (D1's + u1/patches/libvmm) + agent, no guest kernel
#   make u1             everything -> out/u1/loader.img (D1_LINUX= a ready bzImage skips the kernel build)
#   make u1-run         scripts/u1/u1_check.py: §7 items 1-7 on the emulator, result out/u1/u1.json
#   make u1-shell       interactive console with a store (Ctrl-] h/s/x/e/l/p/R/P/S/E/I/M/V; Ctrl-A x quits)
#   make u1-clean       remove build/u1 and out/u1
U1_BUILD     := $(BUILD)/u1
U1_OUT       := $(ROOT)/out/u1
U1_LIBVMM    := $(U1_BUILD)/libvmm
U1_SYS       := $(U1_BUILD)/sys
U1_IMG       := $(U1_OUT)/loader.img
U1_CPU       ?= EPYC,+svm,+npt
U1_TIMEOUT   ?= 5400
U1_RUN_ARGS  ?=
U1_CFLAGS    ?=
override U1_CFLAGS += $(if $(filter 1,$(S1_DEADLINE)),-DLIBVMM_SVM_DEADLINE)

.PHONY: u1 u1-prep u1-run u1-shell u1-clean

u1: $(U1_IMG)

u1-prep: $(S1_BDIR)/elf/initialiser.elf $(U1_LIBVMM)/.patched $(D1_AGENT) $(D1_AGENT_OLD) $(V5_INITRD) $(PYTHON_VENV)

$(U1_LIBVMM)/.patched: $(wildcard v5/patches/libvmm/*.patch v5/patches/sddf/*.patch s1/patches/libvmm/*.patch s4/patches/libvmm/*.patch s5/patches/libvmm/s1/*.patch \
		d1/patches/libvmm/*.patch u1/patches/libvmm/*.patch) scripts/v5/prepare-libvmm.sh scripts/s1/prepare-libvmm.sh scripts/d1/prepare-libvmm.sh \
		scripts/u1/prepare-libvmm.sh
	scripts/u1/prepare-libvmm.sh $(U1_LIBVMM)
	@touch $@

$(U1_IMG): $(S1_BDIR)/elf/initialiser.elf $(U1_LIBVMM)/.patched $(D1_LINUX) $(V5_INITRD) $(D1_AGENT) $(D1_AGENT_OLD) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s1/*.py s1/*.mk \
		d1/*.c d1/*.h d1/*.py d1/*.dsl d1/guest/*_init u1/*.c u1/*.py u1/*.mk) v0/guest/net_client_init FORCE
	@mkdir -p $(U1_SYS) $(U1_OUT)
	$(MAKE) -s -C $(U1_SYS) -f $(ROOT)/u1/u1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S1_SDK) MICROKIT_BOARD=$(S1_BOARD) MICROKIT_CONFIG=$(S1_CONFIG) BUILD_DIR=$(U1_SYS) \
		UNO_CPU_PROFILE=$(S1_CPU_PROFILE) \
		LIBVMM=$(U1_LIBVMM) SDDF=$(U1_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 D1_SRC=$(ROOT)/d1 U1_SRC=$(ROOT)/u1 \
		LINUX=$(D1_LINUX) INITRD=$(V5_INITRD) D1_AGENT=$(D1_AGENT) D1_AGENT_OLD=$(D1_AGENT_OLD) PYTHON=$(PYTHON_VENV) \
		"CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init $(ROOT)/d1/guest/uno_agent_init" \
		"S1_CFLAGS=$(U1_CFLAGS)" > $(U1_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(U1_SYS)/build.log | head -60; exit 1; }
	cp $(U1_SYS)/loader.img $@
	cp $(S1_BDIR)/elf/sel4_32.elf $(U1_OUT)/sel4_32.elf
	cp $(U1_SYS)/report.txt $(U1_OUT)/report.txt
	@ls -la $@

u1-run:
	@test -f $(U1_IMG) || { echo "no $(U1_IMG): run 'make u1' first"; exit 1; }
	python3 -I scripts/u1/u1_check.py --img $(U1_IMG) --kernel $(U1_OUT)/sel4_32.elf --cpu '$(U1_CPU)' \
		--out $(U1_OUT)/run --mkdisk '$(SDDF)/tools/mkvirtdisk' --timeout $(U1_TIMEOUT) $(U1_RUN_ARGS)

u1-shell:
	@test -f $(U1_IMG) || { echo "no $(U1_IMG): run 'make u1' first"; exit 1; }
	python3 -I scripts/s1/s1_run.py --img $(U1_IMG) --kernel $(U1_OUT)/sel4_32.elf --cpu '$(U1_CPU)' \
		--out $(U1_OUT)/shell --mkdisk '$(SDDF)/tools/mkvirtdisk' shell

u1-clean:
	rm -rf $(U1_BUILD) $(U1_OUT)

# ---- LIF-A: a Linux VM of the engine per function call — boot to vsock agent, exec round-trip, identity,
# memory (docs/LIF_DESIGN.md §4, scripts/lif/measure_a.py). The D1 image and stand; emulator, NOT hardware.
#   make lif-a            LIF_RUNS cold starts (default 3) -> out/lif/a.json; LIF_LABEL names the stand in the JSON
#   LIF_ARGS='--reboots 2 --exec-n 20'   more options of the script
LIF_OUT      := $(ROOT)/out/lif
LIF_RUNS     ?= 3
LIF_LABEL    ?= emulator TCG on $(shell hostname)
LIF_ARGS     ?=
LIF_MKDISK   ?= $(SDDF)/tools/mkvirtdisk
LIF_IMG      ?= $(D1_IMG)
LIF_KERNEL   ?= $(D1_OUT)/sel4_32.elf
.PHONY: lif-a
lif-a:
	@test -f $(LIF_IMG) || { echo "no $(LIF_IMG): run 'make d1' first (or LIF_IMG=... LIF_KERNEL=... LIF_MKDISK=...)"; exit 1; }
	@mkdir -p $(LIF_OUT)
	python3 -I scripts/lif/measure_a.py --img $(LIF_IMG) --kernel $(LIF_KERNEL) --cpu '$(D1_CPU)' \
		--disk $(LIF_OUT)/blk_storage --mkdisk '$(LIF_MKDISK)' --out $(LIF_OUT) --runs $(LIF_RUNS) \
		--label '$(LIF_LABEL)' $(LIF_ARGS)

# ---- D2: VM generation ID (vmgenid) for guests woken from snapshots and clones (docs/D2_REPORT.md) ----
# The S2 stand (Linux on our seL4 with VT-x, snapshots; S2's SDK and libvmm tree, unchanged) with the
# vmgenid device in the VMM (d2/vmgenid.c, -DUNO_D2_VMGENID: every restore of a snapshot gives the guest
# a new 128-bit ID from RDSEED/RDRAND and pulses a GED interrupt, Linux reseeds its CRNG), the DSDT
# d2/dsdt.dsl (\_SB.VGEN + \_SB.GED0), the D1 guest kernel (CONFIG_VMGENID, make d1-kernel; pin unchanged)
# and d2probe in the guest's /root. QEMU + KVM with nested VT-x: emulator, NOT hardware.
#   make d2             image -> out/d2/loader.img (S2 SDK and libvmm are built if missing)
#   make d2-run         scenario: drivers bound, E820, same ID in guest and VMM; snapshot of the running
#                       guest keeps the ID; in-place eager/lazy wakes, clones B/C, B woken again: a new ID
#                       and a guest reseed each time, all IDs and first /dev/urandom reads different;
#                       a damaged snapshot is refused without a new ID
#   make d2-clones      D2_CLONES clones of one snapshot taken while the guest ran (eager/lazy alternating)
#   make d2-mutants     scripts/d2/mutants.sh: VMMs that keep the old ID / do not notify must FAIL d2-run;
#                       a VMM without entropy must refuse every wake (d2_run.py refuse)
#   make d2-foreign     a snapshot of the plain S2 image (no D2) is not woken by the D2 VMM (eager, lazy)
#   make d2-shell       interactive console (Ctrl-] h/s/x/e/l/p/v; Ctrl-A x quits QEMU)
#   D2_VARIANT=name D2_CFLAGS=-D...   another image (mutants): build/d2/sys-<name>, out/d2-<name>
# The same on the S1 stand (SVM, AMD; S1's SDK and libvmm tree; QEMU TCG with nested SVM, timeouts x5):
#   make d2-s1 / d2-s1-run / d2-s1-clones / d2-s1-refuse / d2-s1-foreign   -> out/d2-s1[-<variant>]
#   D2_PLAT=-s1 make d2-mutants                            the mutants on S1
# and on the S3 stand (VT-x, S3_VCPUS VCPUs on S3_NODES host cores; S3's SDK and libvmm tree; QEMU + KVM):
#   make d2-s3 / d2-s3-run / d2-s3-clones / d2-s3-refuse / d2-s3-foreign   -> out/d2-s3[-<variant>]
D2_BUILD     := $(BUILD)/d2
D2_VARIANT   ?=
D2_CFLAGS    ?=
D2_SYS       := $(D2_BUILD)/sys$(if $(D2_VARIANT),-$(D2_VARIANT))
D2_OUT       := $(ROOT)/out/d2$(if $(D2_VARIANT),-$(D2_VARIANT))
D2_IMG       := $(D2_OUT)/loader.img
D2_LINUX     ?= $(D1_LINUX)
D2_PROBE     := $(D2_BUILD)/guest/d2probe
D2_PORTS     ?= 42950-42999
D2_TIMEOUT   ?= 3600
D2_CLONES    ?= 10
D2_RUN_ARGS  ?=
D2_TAG       ?=
D2_PY        := UNO_VMM_PORT_RANGE=$(D2_PORTS) python3 -I scripts/d2/d2_run.py --img $(D2_IMG) \
	--kernel $(D2_OUT)/sel4_32.elf --accel $(S2_ACCEL) --cpu '$(S2_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' \
	--timeout $(D2_TIMEOUT)

.PHONY: d2 d2-run d2-clones d2-mutants d2-repeat d2-refuse d2-foreign d2-shell d2-clean

d2: $(D2_IMG)

$(D2_PROBE): d2/guest/d2probe.c
	@mkdir -p $(dir $@)
	gcc -static -O2 -Wall -o $@ $<

$(D2_IMG): $(S2_BDIR)/elf/initialiser.elf $(S2_LIBVMM)/.patched $(D2_LINUX) $(V5_INITRD) $(D2_PROBE) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s1/*.py s2/*.c s2/*.h s2/*.mk d2/*.c d2/*.h d2/*.dsl) v0/guest/net_client_init FORCE
	@mkdir -p $(D2_SYS) $(D2_OUT)
	$(MAKE) -s -C $(D2_SYS) -f $(ROOT)/s2/s2.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S2_SDK) MICROKIT_BOARD=$(S2_BOARD) MICROKIT_CONFIG=$(S2_CONFIG) BUILD_DIR=$(D2_SYS) \
		LIBVMM=$(S2_LIBVMM) SDDF=$(S2_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 S2_SRC=$(ROOT)/s2 \
		D2_SRC=$(ROOT)/d2 D2_PROBE=$(D2_PROBE) "D2_CFLAGS=$(D2_CFLAGS)" \
		LINUX=$(D2_LINUX) INITRD=$(V5_INITRD) \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"S2_CFLAGS=$(if $(filter 1,$(S2_DEADLINE)),-DLIBVMM_VMX_DEADLINE)" > $(D2_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(D2_SYS)/build.log | head -60; exit 1; }
	cp $(D2_SYS)/loader.img $@
	cp $(S2_BDIR)/elf/sel4_32.elf $(D2_OUT)/sel4_32.elf
	cp $(D2_SYS)/report.txt $(D2_OUT)/report.txt
	@ls -la $@

d2-run:
	@test -f $(D2_IMG) || { echo "no $(D2_IMG): run 'make d2' first"; exit 1; }
	$(D2_PY) --out $(D2_OUT)/run$(D2_TAG) scenario $(D2_RUN_ARGS)

d2-clones:
	@test -f $(D2_IMG) || { echo "no $(D2_IMG): run 'make d2' first"; exit 1; }
	$(D2_PY) --out $(D2_OUT)/clones$(D2_TAG) --clones $(D2_CLONES) clones $(D2_RUN_ARGS)

# a VMM built with D2_CFLAGS=-DD2_TEST_NO_ENTROPY must refuse to wake D2_SNAPSHOT (a snapshot of a normal d2
# image) and refuse to boot
D2_SNAPSHOT ?= $(ROOT)/out/d2/run/snap-running.bin
d2-refuse:
	@test -f $(D2_IMG) || { echo "no $(D2_IMG): run 'make d2' first"; exit 1; }
	$(D2_PY) --out $(D2_OUT)/refuse$(D2_TAG) --snapshot $(D2_SNAPSHOT) refuse

# a snapshot of the plain S2 image (no D2: make s2) must not be woken by the D2 VMM
d2-foreign:
	@test -f $(D2_IMG) -a -f $(S2_IMG) || { echo "run 'make d2 s2' first"; exit 1; }
	$(D2_PY) --out $(D2_OUT)/foreign$(D2_TAG) --foreign-img $(S2_IMG) foreign

d2-mutants:
	JOBS=$(JOBS) D2_PORTS=$(D2_PORTS) scripts/d2/mutants.sh

# the scenario D2_REPEAT times (D2_PLAT= / -s1 / -s3)
D2_REPEAT ?= 10
d2-repeat:
	D2_REPEAT=$(D2_REPEAT) D2_PORTS=$(D2_PORTS) scripts/d2/repeat.sh

d2-shell:
	@test -f $(D2_IMG) || { echo "no $(D2_IMG): run 'make d2' first"; exit 1; }
	UNO_VMM_PORT_RANGE=$(D2_PORTS) python3 -I scripts/s1/s1_run.py --img $(D2_IMG) --kernel $(D2_OUT)/sel4_32.elf \
		--accel $(S2_ACCEL) --cpu '$(S2_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' --out $(D2_OUT)/shell shell

D2S1_SYS     := $(D2_BUILD)/s1-sys$(if $(D2_VARIANT),-$(D2_VARIANT))
D2S1_OUT     := $(ROOT)/out/d2-s1$(if $(D2_VARIANT),-$(D2_VARIANT))
D2S1_IMG     := $(D2S1_OUT)/loader.img
D2S1_PY      := UNO_VMM_PORT_RANGE=$(D2_PORTS) python3 -I scripts/d2/d2_run.py --img $(D2S1_IMG) \
	--kernel $(D2S1_OUT)/sel4_32.elf --accel tcg --cpu '$(S1_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' \
	--timeout $(D2_TIMEOUT)

.PHONY: d2-s1 d2-s1-run d2-s1-clones d2-s1-refuse d2-s1-foreign

d2-s1: $(D2S1_IMG)

$(D2S1_IMG): $(S1_BDIR)/elf/initialiser.elf $(S1_LIBVMM)/.patched $(D2_LINUX) $(V5_INITRD) $(D2_PROBE) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s1/*.py s1/*.mk d2/*.c d2/*.h d2/*.dsl) v0/guest/net_client_init FORCE
	@mkdir -p $(D2S1_SYS) $(D2S1_OUT)
	$(MAKE) -s -C $(D2S1_SYS) -f $(ROOT)/s1/s1.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S1_SDK) MICROKIT_BOARD=$(S1_BOARD) MICROKIT_CONFIG=$(S1_CONFIG) BUILD_DIR=$(D2S1_SYS) \
		LIBVMM=$(S1_LIBVMM) SDDF=$(S1_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 LINUX=$(D2_LINUX) INITRD=$(V5_INITRD) \
		D2_SRC=$(ROOT)/d2 D2_PROBE=$(D2_PROBE) "D2_CFLAGS=$(D2_CFLAGS)" \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"S1_CFLAGS=$(S1_CFLAGS)" > $(D2S1_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(D2S1_SYS)/build.log | head -60; exit 1; }
	cp $(D2S1_SYS)/loader.img $@
	cp $(S1_BDIR)/elf/sel4_32.elf $(D2S1_OUT)/sel4_32.elf
	cp $(D2S1_SYS)/report.txt $(D2S1_OUT)/report.txt
	@ls -la $@

d2-s1-run:
	@test -f $(D2S1_IMG) || { echo "no $(D2S1_IMG): run 'make d2-s1' first"; exit 1; }
	$(D2S1_PY) --out $(D2S1_OUT)/run$(D2_TAG) scenario $(D2_RUN_ARGS)

d2-s1-clones:
	@test -f $(D2S1_IMG) || { echo "no $(D2S1_IMG): run 'make d2-s1' first"; exit 1; }
	$(D2S1_PY) --out $(D2S1_OUT)/clones$(D2_TAG) --clones $(D2_CLONES) clones $(D2_RUN_ARGS)

d2-s1-foreign:
	@test -f $(D2S1_IMG) -a -f $(S1_IMG) || { echo "run 'make d2-s1 s1' first"; exit 1; }
	$(D2S1_PY) --out $(D2S1_OUT)/foreign$(D2_TAG) --foreign-img $(S1_IMG) foreign

d2-s1-refuse:
	@test -f $(D2S1_IMG) || { echo "no $(D2S1_IMG): run 'make d2-s1' first"; exit 1; }
	$(D2S1_PY) --out $(D2S1_OUT)/refuse$(D2_TAG) --snapshot $(D2_SNAPSHOT) refuse

D2S3_SYS     := $(D2_BUILD)/s3-sys-v$(S3_VCPUS)n$(S3_NODES)$(if $(D2_VARIANT),-$(D2_VARIANT))
D2S3_OUT     := $(ROOT)/out/d2-s3$(if $(D2_VARIANT),-$(D2_VARIANT))
D2S3_IMG     := $(D2S3_OUT)/loader.img
D2S3_PY      := UNO_VMM_PORT_RANGE=$(D2_PORTS) python3 -I scripts/d2/d2_run.py --img $(D2S3_IMG) \
	--kernel $(D2S3_OUT)/sel4_32.elf --accel $(S3_ACCEL) --cpu '$(S3_CPU)' --mkdisk '$(SDDF)/tools/mkvirtdisk' \
	--smp $(S3_NODES) --vcpus $(S3_VCPUS) --timeout $(D2_TIMEOUT)

.PHONY: d2-s3 d2-s3-run d2-s3-clones d2-s3-refuse d2-s3-foreign

d2-s3: $(D2S3_IMG)

$(D2S3_IMG): $(S3_BDIR)/elf/initialiser.elf $(S3_LIBVMM)/.patched $(D2_LINUX) $(V5_INITRD) $(D2_PROBE) $(PYTHON_VENV) \
		$(wildcard cpuprof/*.c cpuprof/*.h cpuprof/*.py cpuprof/profiles/*.profile s1/*.c s1/*.h s2/*.h s3/*.c s3/*.h s3/*.py s3/*.mk x2/guest/*.c d2/*.c d2/*.h d2/*.dsl) \
		v0/guest/net_client_init FORCE
	@mkdir -p $(D2S3_SYS) $(D2S3_OUT)
	$(MAKE) -s -C $(D2S3_SYS) -f $(ROOT)/s3/s3.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(S3_SDK) MICROKIT_BOARD=$(S3_BOARD) MICROKIT_CONFIG=$(S3_CONFIG) BUILD_DIR=$(D2S3_SYS) \
		LIBVMM=$(S3_LIBVMM) SDDF=$(S3_LIBVMM)/dep/sddf S1_SRC=$(ROOT)/s1 S2_SRC=$(ROOT)/s2 S3_SRC=$(ROOT)/s3 \
		X2_SRC=$(ROOT)/x2 LINUX=$(D2_LINUX) INITRD=$(V5_INITRD) \
		D2_SRC=$(ROOT)/d2 D2_PROBE=$(D2_PROBE) "D2_CFLAGS=$(D2_CFLAGS)" \
		PYTHON=$(PYTHON_VENV) "CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		S3_VCPUS=$(S3_VCPUS) S3_VCPU_CPUS=$(S3_VCPU_CPUS) \
		"S3_CFLAGS=$(S3_CFLAGS) -DLIBVMM_VMX_DEADLINE $(if $(filter 1,$(S3_PAUSE_YIELD)),-DX2_PAUSE_YIELD)" \
		> $(D2S3_SYS)/build.log 2>&1 || { grep -E -A3 'error|Error|ERROR|panicked' $(D2S3_SYS)/build.log | head -60; exit 1; }
	cp $(D2S3_SYS)/loader.img $@
	cp $(S3_BDIR)/elf/sel4_32.elf $(D2S3_OUT)/sel4_32.elf
	cp $(D2S3_SYS)/report.txt $(D2S3_OUT)/report.txt
	@ls -la $@

d2-s3-run:
	@test -f $(D2S3_IMG) || { echo "no $(D2S3_IMG): run 'make d2-s3' first"; exit 1; }
	$(D2S3_PY) --out $(D2S3_OUT)/run$(D2_TAG) scenario $(D2_RUN_ARGS)

d2-s3-clones:
	@test -f $(D2S3_IMG) || { echo "no $(D2S3_IMG): run 'make d2-s3' first"; exit 1; }
	$(D2S3_PY) --out $(D2S3_OUT)/clones$(D2_TAG) --clones $(D2_CLONES) clones $(D2_RUN_ARGS)

d2-s3-foreign:
	@test -f $(D2S3_IMG) -a -f $(S3_IMG) || { echo "run 'make d2-s3 s3' first"; exit 1; }
	$(D2S3_PY) --out $(D2S3_OUT)/foreign$(D2_TAG) --foreign-img $(S3_IMG) foreign

d2-s3-refuse:
	@test -f $(D2S3_IMG) || { echo "no $(D2S3_IMG): run 'make d2-s3' first"; exit 1; }
	$(D2S3_PY) --out $(D2S3_OUT)/refuse$(D2_TAG) --snapshot $(D2_SNAPSHOT) refuse

d2-clean:
	rm -rf $(D2_BUILD)/sys* $(D2_BUILD)/s1-sys* $(D2_BUILD)/s3-sys* $(ROOT)/out/d2 $(ROOT)/out/d2-*

# ---------------------------------------------------------------------------------------------------
# Signed boot/update image (docs/IMAGE_SIGNING.md): verifier crate (no_std) + uno-image-sign.
# `image-test` is light (one small crate): fine on the dev machine under nice. TEST key only, in a temp dir.
IMAGE_DIR    := $(ROOT)/image
IMAGE_TARGET ?= $(ROOT)/build/image-target
IMAGE_JOBS   ?= 2
IMAGE_SIGN   := $(IMAGE_TARGET)/release/uno-image-sign
.PHONY: image-test image-sign image-nostd

# the TEST key pair and the trusted list the verifier bakes in (image/verify/build.rs reads build/image-sign/trusted.keys):
# made once by keygen-test; QEMU only — never on an image for real hardware. IMAGE_KEYDIR, IMAGE_TEST_KEY and
# IMAGE_TRUSTED are defined with the installer's stand above (a prerequisite there).

$(IMAGE_TRUSTED): | image-sign
	$(IMAGE_SIGN) keygen-test $(IMAGE_KEYDIR)

image-sign:
	cd $(IMAGE_DIR) && CARGO_TARGET_DIR=$(IMAGE_TARGET) nice -n 10 cargo build --locked --offline -j $(IMAGE_JOBS) --release -p uno-image-sign

image-test: image-sign
	cd $(IMAGE_DIR) && CARGO_TARGET_DIR=$(IMAGE_TARGET) nice -n 10 cargo test --locked --offline -j $(IMAGE_JOBS) -p uno-image -p uno-abstate -p uno-devkey -p uno-ramband
	$(IMAGE_DIR)/tests/cli.sh $(IMAGE_SIGN)

# The verifier must build for the loader (UEFI) and the manager (bare metal) without std.
# curve25519-dalek picks its simd backend on any x86_64 and rustc 1.99 dies (SIGILL in LLVM) on the
# targets without SSE: the serial backend by cfg (C found it for x86_64-unknown-none, m1.mk).
CURVE_SERIAL := --cfg curve25519_dalek_backend="serial"
image-nostd:
	cd $(IMAGE_DIR) && for t in x86_64-unknown-uefi x86_64-unknown-none; do \
		CARGO_TARGET_DIR=$(IMAGE_TARGET) RUSTFLAGS='$(CURVE_SERIAL)' nice -n 10 cargo build --locked --offline -j $(IMAGE_JOBS) --release -p uno-image -p uno-abstate -p uno-devkey -p uno-ramband --target $$t || exit 1; done

# ---- our EFI loader (B, docs/USB_BOOT.md §3): boot/efi, built on Intel for x86_64-unknown-uefi ------
#   make efi-loader                   -> build/efi-target/x86_64-unknown-uefi/release/uno-efi-loader.efi
#   make efi-image EFI_VAR=m1-s64     the variant's kernel + loader.img + variant.conf packed and signed
#                                     with the TEST key of build/image-sign (QEMU only) -> out/usb/<var>-uno.img
#   make usb-image-efi EFI_VAR=m1-s64 the stick with our loader and that image -> out/usb/<var>-efi-usb.img
#   make usb-rehearsal STICK_IMG=out/usb/m1-s64-efi-usb.img   boots it in QEMU+OVMF as the GRUB stick
# Crates: make deps fetches them (cargo fetch --locked, like image/); the build itself runs --offline.
EFI_DIR      := $(ROOT)/boot/efi
EFI_TARGET   ?= $(ROOT)/build/efi-target
EFI_JOBS     ?= 2
EFI_LOADER   := $(EFI_TARGET)/x86_64-unknown-uefi/release/uno-efi-loader.efi
EFI_VAR      ?= $(M1HW_VAR)
EFI_VERSION  ?= 1
EFI_TEST_KEY := $(ROOT)/build/image-sign/test-image.key
EFI_IMG      := $(STICK_OUT)/$(EFI_VAR)-uno.img
.PHONY: efi-loader efi-image usb-image-efi efi-bad-test
efi-loader:
	python3 -I scripts/m1/ram_band_check.py
	cd $(EFI_DIR) && CARGO_TARGET_DIR=$(EFI_TARGET) CARGO_TARGET_X86_64_UNKNOWN_UEFI_RUSTFLAGS='$(CURVE_SERIAL)' \
		nice -n 10 cargo build --locked --offline -j $(EFI_JOBS) --release --target x86_64-unknown-uefi
	@# the loader must not hold a block marker itself: it is carried in the installer's ESP inside a system image
	@python3 -I -c 'import sys; d = open(sys.argv[1], "rb").read(); bad = [m for m in (b"UNO-DEVICE-KEY/1", b"UNO-SCREEN/1\0\0\0\0") if m in d]; sys.exit("%s holds a block marker: %r (uno_devkey keeps them masked)" % (sys.argv[1], bad) if bad else 0)' $(EFI_LOADER)
	@ls -la $(EFI_LOADER)

efi-image: image-sign
	@test -d $(HW_STAGE)/$(EFI_VAR) || { echo "no $(HW_STAGE)/$(EFI_VAR): run 'make m1-hw M1HW_VAR=$(EFI_VAR)' first"; exit 1; }
	@test -f $(EFI_TEST_KEY) || { echo "no TEST key: $(IMAGE_SIGN) keygen-test build/image-sign --label qemu-test (QEMU only)"; exit 1; }
	@mkdir -p $(STICK_OUT)
	$(IMAGE_SIGN) pack --target x86_64-uefi-laptop --version $(EFI_VERSION) --epoch 1 \
		--build "$(EFI_VAR) $(shell git -C $(ROOT) rev-parse --short HEAD 2>/dev/null)" \
		--kernel $(HW_STAGE)/$(EFI_VAR)/sel4_32.elf --system $(HW_STAGE)/$(EFI_VAR)/loader.img \
		--data $(HW_STAGE)/$(EFI_VAR)/variant.conf \
		$(if $(wildcard $(HW_STAGE)/$(EFI_VAR)/sel4_32-x2apic.elf),--kernel-x2apic $(HW_STAGE)/$(EFI_VAR)/sel4_32-x2apic.elf) \
		--out $(EFI_IMG).unsigned
	$(IMAGE_SIGN) sign-test --key $(EFI_TEST_KEY) --in $(EFI_IMG).unsigned --out $(EFI_IMG)
	@rm -f $(EFI_IMG).unsigned
	$(IMAGE_SIGN) show $(EFI_IMG)

usb-image-efi:
	@test -f $(EFI_LOADER) || { echo "no $(EFI_LOADER): make efi-loader"; exit 1; }
	@test -f $(EFI_IMG) || { echo "no $(EFI_IMG): make efi-image"; exit 1; }
	hw/mkusb.sh $(HW_STAGE)/$(EFI_VAR) $(STICK_OUT)/$(EFI_VAR)-efi-usb.img --efi $(EFI_LOADER) --image $(EFI_IMG)

# The negative check of docs/USB_BOOT.md §3 step 3: one bit of the kernel component flipped, the stick must
# stop at the loader's "image: hash mismatch" on the screen (rehearse.py reads it), nothing booted.
efi-bad-test:
	@test -f $(EFI_LOADER) && test -f $(EFI_IMG) || { echo "make efi-loader efi-image first"; exit 1; }
	python3 -I -c 'import sys; b = bytearray(open(sys.argv[1], "rb").read()); b[4096 + 777] ^= 1; open(sys.argv[2], "wb").write(b)' \
		$(EFI_IMG) $(STICK_OUT)/$(EFI_VAR)-bad-uno.img
	hw/mkusb.sh $(HW_STAGE)/$(EFI_VAR) $(STICK_OUT)/$(EFI_VAR)-bad-usb.img --efi $(EFI_LOADER) --image $(STICK_OUT)/$(EFI_VAR)-bad-uno.img
	@mkdir -p $(HW_BUILD)/rehearsal/usb-$(EFI_VAR)-bad
	python3 -I scripts/hw/rehearse.py --image $(STICK_OUT)/$(EFI_VAR)-bad-usb.img --attach usb --name $(EFI_VAR)-bad \
		--work $(HW_BUILD)/rehearsal/usb-$(EFI_VAR)-bad --out $(STICK_OUT) --expect 'hash mismatch' --fail 'M1 PASS|booting seL4' \
		--timeout 120 $(USB_REH_OPTS) --extra '-serial file:$(HW_BUILD)/rehearsal/usb-$(EFI_VAR)-bad/com2.log $(HW_QEMU)'

# ---- shim + MOK (B, docs/USB_BOOT.md §4): Secure Boot on a laptop with Microsoft's keys only --------------
#   make shim-fetch                   Debian's Microsoft-signed shim 16.1 (UEFI CA 2011 + 2023) and its MokManager
#                                     and fallback, .debs by pinned sha256 -> build/shim/*.efi.signed
#   make efi-sign                     Authenticode-sign the loader with the MOK key: EFI_MOK_KEY + EFI_MOK_CERT
#                                     (default: the QEMU-only test pair of build/mok, made by make mok-test-key)
#   make efi-sign-request / efi-attach EFI_SIG=<pk7>   the gate's way: the unsigned loader goes to the gate,
#                                     its detached PKCS#7 comes back and is attached here (no key on this machine)
#   make usb-image-shim EFI_VAR=m1-s64   the stick: shim -> our signed loader -> the signed image
#   make efi-sb-vars                  OVMF variables with Microsoft's keys and our MOK certificate enrolled
#                                     (what MokManager's "Enroll key from disk" leaves behind) -> build/mok/OVMF_VARS.mok.fd
#   make efi-sb-test                  QEMU, Secure Boot on, MOK enrolled: shim -> loader -> seL4, M1 PASS
#   make efi-sb-refused-test          QEMU, Secure Boot on, nothing enrolled: shim must refuse the loader
SHIM_DIR      := $(ROOT)/build/shim
SHIM_POOL     := https://deb.debian.org/debian/pool/main/s
SHIM_DEBS     := shim-signed/shim-signed_1.51+16.1-2_amd64.deb shim-helpers-amd64-signed/shim-helpers-amd64-signed_1+16.1+2~deb13u1_amd64.deb
SHIM_SHA256   := 993868c31cca3eab054a0c51c124a4a8b3904f49fb002feb4b09cb9415200e74 7e950d75d5a40ecc0a99f727452ce35780b47a04d9a2cc3b1ff7c2bb316c033e
MOK_DIR       := $(ROOT)/build/mok
EFI_MOK_KEY   ?= $(MOK_DIR)/test-mok.key
EFI_MOK_CERT  ?= $(MOK_DIR)/test-mok.crt
EFI_MOK_DER   ?= $(MOK_DIR)/test-mok.der
EFI_MOK_OWNER ?= 7a3b1b2c-5e4d-4f60-9a1e-6e766d650100
EFI_SIGNED    := $(EFI_TARGET)/uno-efi-loader.signed.efi
EFI_SB_VARS   := $(MOK_DIR)/OVMF_VARS.mok.fd
OVMF_MS_CODE  ?= /usr/share/OVMF/OVMF_CODE_4M.ms.fd
OVMF_MS_VARS  ?= /usr/share/OVMF/OVMF_VARS_4M.ms.fd
VIRT_FW_VARS  ?= $(HOME)/opt/uv/uv tool run --from virt-firmware virt-fw-vars
SB_STICK      := $(STICK_OUT)/$(EFI_VAR)-shim-usb.img
# Ubuntu's Secure Boot OVMF builds (.ms.fd, .secboot.fd) have SMM_REQUIRE: without q35 + SMM the firmware never
# starts (black screen, "Guest has not initialized the display"); the variable flash is SMM-only ('secure').
SB_MACHINE    ?= q35,smm=on,max-ram-below-4g=4G
SB_QEMU       := -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1
.PHONY: shim-fetch mok-test-key efi-sign efi-sign-request efi-attach usb-image-shim efi-sb-vars efi-sb-test efi-sb-refused-test
shim-fetch:
	@mkdir -p $(SHIM_DIR)/deb
	@set -e; cd $(SHIM_DIR)/deb; i=0; for d in $(SHIM_DEBS); do i=$$((i+1)); f=$$(basename $$d); \
		[ -f $$f ] || curl -sS -m 300 -o $$f $(SHIM_POOL)/$$d; \
		want=$$(echo $(SHIM_SHA256) | cut -d' ' -f$$i); got=$$(sha256sum $$f | cut -d' ' -f1); \
		[ "$$want" = "$$got" ] || { echo "shim-fetch: $$f: sha256 $$got, expected $$want"; rm -f $$f; exit 1; }; \
		dpkg-deb --fsys-tarfile $$f | tar -x -C $(SHIM_DIR) --strip-components=4 --wildcards './usr/lib/shim/*.efi.signed'; done
	@ls -la $(SHIM_DIR)/*.efi.signed
	@l=$$(sbverify --list $(SHIM_DIR)/shimx64.efi.signed 2>/dev/null); for ca in 'Microsoft Corporation UEFI CA 2011' 'Microsoft UEFI CA 2023'; do \
		echo "$$l" | grep -q "subject: .*CN=$$ca" || { echo "shim-fetch: shimx64.efi.signed is not signed by $$ca"; exit 1; }; done; \
		echo "shim: signed by Microsoft UEFI CA 2011 and 2023"

# QEMU only: a self-signed MOK pair. The production signing key never comes here (docs/USB_BOOT.md §4).
# (one shell: an `exit 0` on a line of its own ended only that line, and the pair was made anew every time - the
# enrolled OVMF_VARS.mok.fd then no longer matched the loader's signature, 27.11)
mok-test-key:
	@if test -f $(MOK_DIR)/test-mok.key; then echo "$(MOK_DIR)/test-mok.key exists"; else set -e; mkdir -p $(MOK_DIR); \
		openssl req -new -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=UNO test MOK (QEMU only)/" \
			-keyout $(MOK_DIR)/test-mok.key -out $(MOK_DIR)/test-mok.crt; \
		openssl x509 -outform DER -in $(MOK_DIR)/test-mok.crt -out $(MOK_DIR)/test-mok.der; fi

efi-sign:
	@test -f $(EFI_LOADER) || { echo "no $(EFI_LOADER): make efi-loader"; exit 1; }
	@test -f $(EFI_MOK_KEY) && test -f $(EFI_MOK_CERT) || { echo "no MOK key/cert: EFI_MOK_KEY=… EFI_MOK_CERT=… (QEMU: make mok-test-key)"; exit 1; }
	sbsign --key $(EFI_MOK_KEY) --cert $(EFI_MOK_CERT) --output $(EFI_SIGNED) $(EFI_LOADER)
	sbverify --cert $(EFI_MOK_CERT) $(EFI_SIGNED)
	@objcopy -O binary --only-section=.sbat $(EFI_SIGNED) /dev/stdout | tr -d '\0' | sed 's/^/  sbat: /'

# The gate holds the key: it signs the very bytes of $(EFI_LOADER) (sbsign --detached there) and returns the PKCS#7.
efi-sign-request:
	@test -f $(EFI_LOADER) || { echo "no $(EFI_LOADER): make efi-loader"; exit 1; }
	@echo "to the gate: $(EFI_LOADER) sha256 $$(sha256sum $(EFI_LOADER) | cut -d' ' -f1); back: its detached PKCS#7 -> make efi-attach EFI_SIG=<file>"
efi-attach:
	@test -n "$(EFI_SIG)" && test -f "$(EFI_SIG)" || { echo "EFI_SIG=<detached PKCS#7 from the gate>"; exit 1; }
	cp $(EFI_LOADER) $(EFI_SIGNED) && sbattach --attach $(EFI_SIG) $(EFI_SIGNED)
	sbverify --list $(EFI_SIGNED)

usb-image-shim:
	@test -f $(EFI_SIGNED) || { echo "no $(EFI_SIGNED): make efi-sign"; exit 1; }
	@test -f $(EFI_IMG) || { echo "no $(EFI_IMG): make efi-image"; exit 1; }
	@test -f $(SHIM_DIR)/shimx64.efi.signed || { echo "make shim-fetch first"; exit 1; }
	hw/mkusb.sh $(HW_STAGE)/$(EFI_VAR) $(SB_STICK) --efi $(EFI_SIGNED) --image $(EFI_IMG) \
		--shim $(SHIM_DIR) --mok-cert $(EFI_MOK_DER) $(SB_MKUSB_OPTS)

efi-sb-vars:
	@test -f $(OVMF_MS_VARS) || { echo "no $(OVMF_MS_VARS) (package ovmf)"; exit 1; }
	$(VIRT_FW_VARS) -i $(OVMF_MS_VARS) -o $(EFI_SB_VARS) --add-mok $(EFI_MOK_OWNER) $(EFI_MOK_CERT)
	$(VIRT_FW_VARS) -i $(EFI_SB_VARS) -p | grep -i -A2 'MokList\|SecureBoot' | head -12

SB_WORK := $(HW_BUILD)/rehearsal/sb-$(EFI_VAR)
# the stand's step list follows the variant (m1-s64 -> M1HW_TESTS=64) unless given on the command line
efi-sb-test: M1HW_TESTS := $(or $(patsubst m1-s%,%,$(filter m1-s%,$(EFI_VAR))),$(M1HW_TESTS))
efi-sb-test:
	@test -f $(SB_STICK) || { echo "no $(SB_STICK): make usb-image-shim"; exit 1; }
	@test -f $(EFI_SB_VARS) || { echo "no $(EFI_SB_VARS): make efi-sb-vars"; exit 1; }
	@mkdir -p $(SB_WORK) && rm -f $(SB_WORK)/com2.log && cp $(EFI_SB_VARS) $(SB_WORK)/OVMF_VARS.fd
	python3 -I scripts/hw/rehearse.py --image $(SB_STICK) --attach usb --name $(EFI_VAR)-sb \
		--work $(SB_WORK) --out $(STICK_OUT) --expect '$(M1HW_EXPECT)' --fail 'M1 FAIL|REHEARSAL: the fallback|Verification failed' \
		--timeout $(M1HW_TIMEOUT) $(USB_REH_OPTS) $(if $(m1hw_live), --font $(M1HW_LIVE_FONT)) --machine '$(SB_MACHINE)' --ovmf-code $(OVMF_MS_CODE) --vars-file $(SB_WORK)/OVMF_VARS.fd \
		--extra '-serial file:$(SB_WORK)/com2.log $(SB_QEMU) $(HW_QEMU)'
	python3 -I scripts/hw/m1_log_check.py --log $(SB_WORK)/com2.log --steps $(M1HW_STEPS)
	@$(call m1hw_live_check,$(SB_WORK))
	@grep -a -m1 'uno.slot=' $(SB_WORK)/com2.log | sed 's/^/  seL4 cmdline: /' || true

# Nothing enrolled: shim must not start our loader; the loader's first screen line must not appear.
efi-sb-refused-test:
	@test -f $(SB_STICK) || { echo "no $(SB_STICK): make usb-image-shim"; exit 1; }
	@mkdir -p $(SB_WORK)-refused && rm -f $(SB_WORK)-refused/com2.log
	-python3 -I scripts/hw/rehearse.py --image $(SB_STICK) --attach usb --name $(EFI_VAR)-sb-refused \
		--work $(SB_WORK)-refused --out $(STICK_OUT) --expect 'UNO loader' --timeout 60 --settle 2 $(USB_REH_OPTS) \
		--machine '$(SB_MACHINE)' --ovmf-code $(OVMF_MS_CODE) --ovmf-vars $(OVMF_MS_VARS) \
		--extra '-serial file:$(SB_WORK)-refused/com2.log $(SB_QEMU) $(HW_QEMU)' > $(SB_WORK)-refused/rehearse.log 2>&1
	@cat $(SB_WORK)-refused/serial.log $(SB_WORK)-refused/com2.log 2>/dev/null | grep -a -q 'BdsDxe' \
		|| { echo "SB REFUSED TEST: no run (the firmware said nothing; see $(SB_WORK)-refused/rehearse.log)"; tail -3 $(SB_WORK)-refused/rehearse.log; exit 1; }
	@if grep -a -q 'UNO loader' $(SB_WORK)-refused/serial.log; then echo "SB REFUSED TEST: FAIL (the loader ran without a MOK)"; exit 1; fi
	@cat $(SB_WORK)-refused/serial.log $(SB_WORK)-refused/com2.log | tr -d '\000' | grep -a -o -m1 'Verification failed: ([^)]*) [A-Za-z ]*' | sed 's/^/  shim: /' || true
	@cat $(SB_WORK)-refused/serial.log $(SB_WORK)-refused/com2.log | grep -a -q 'Verification failed: (0x1A) Security Violation' \
		|| { echo "SB REFUSED TEST: FAIL (shim refused the loader, but not for the missing MOK: a PE or SBAT problem)"; exit 1; }
	@echo "SB REFUSED TEST: PASS (shim: Security Violation, the loader is signed by a key the firmware does not know)"

# ---- r8169: the Realtek RTL8111/8168 PCIe Ethernet core (nic/r8169/, docs/R8169.md) ------------------------------
# Host test over a register model (QEMU has no RTL8168): identification, strict refusal, «DMA only after a link on
# this port», the rings.
R8169_DIR      := $(ROOT)/nic/r8169
R8169_TEST_OUT := $(BUILD)/r8169-test
.PHONY: r8169-test
r8169-test:
	@mkdir -p $(R8169_TEST_OUT)
	@cc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
		-o $(R8169_TEST_OUT)/test_r8169 $(R8169_DIR)/test/test_r8169.c $(R8169_DIR)/test/r8169_model.c $(R8169_DIR)/r8169.c
	@$(R8169_TEST_OUT)/test_r8169
	@cc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
		-o $(R8169_TEST_OUT)/test_pci_bar $(R8169_DIR)/test/test_pci_bar.c
	@$(R8169_TEST_OUT)/test_pci_bar

# ---- usbnet: USB Ethernet (CDC-ECM, RNDIS) class driver over the xHCI host (usbnet/, docs/USBNET.md) ------------
# Host test: the driver over a model of QEMU's usb-net (usbnet/test/usbh_model.c), no seL4, no QEMU.
USBNET_DIR      := $(ROOT)/usbnet
USBNET_TEST_OUT := $(BUILD)/usbnet-test
USBNET_SRC := $(USBNET_DIR)/usbnet.c $(USBNET_DIR)/usbnet_match.c $(USBNET_DIR)/asix.c $(USBNET_DIR)/rndis.c $(USBNET_DIR)/usb_desc.c \
	$(USBNET_DIR)/cdc_ecm.c
.PHONY: usbnet-test usbnet-clean
usbnet-test:
	@mkdir -p $(USBNET_TEST_OUT)
	@cc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -DUSBNET_HOST_TEST \
		-o $(USBNET_TEST_OUT)/test_usbnet $(USBNET_DIR)/test/test_usbnet.c $(USBNET_DIR)/test/usbh_model.c $(USBNET_SRC)
	@$(USBNET_TEST_OUT)/test_usbnet
usbnet-clean:
	rm -rf $(USBNET_TEST_OUT)

# ---- usb-files: files on the stick (docs/V4_USB_FILES.md steps 3, 4): the LBA guard and the FAT32 writer -------------
#   make usb-files-test        pure C host test over a RAM disk (usb/test/test_usb_files.c): the guard's sweep and
#                              every refusal, the writer's names, chains, FSInfo, full volume, device errors
#   make usb-files-host        the same code over images made by sgdisk + mformat, checked by sgdisk -v, fsck.fat -n,
#                              mtype (usb/test/usb_files_host.sh; needs mtools, dosfstools, gdisk: the Intel reference machine)
USB_FILES_TEST_OUT := $(BUILD)/usb-files-test
USB_FILES_SRC := $(ROOT)/usb/lba_guard.c $(ROOT)/usb/fat32w.c
.PHONY: usb-files-test usb-files-host usb-files-clean
usb-files-test:
	@mkdir -p $(USB_FILES_TEST_OUT)
	@cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -I $(ROOT)/usb \
		-o $(USB_FILES_TEST_OUT)/test_usb_files $(ROOT)/usb/test/test_usb_files.c $(ROOT)/usb/test/disk_model.c $(USB_FILES_SRC)
	@$(USB_FILES_TEST_OUT)/test_usb_files
	@# the class driver and the files layer against a hostile stick / broker (a fake usbh.h, the sDDF printf stubbed)
	@cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -I $(ROOT)/usb -I $(ROOT)/usb/test/host_stub \
		-o $(USB_FILES_TEST_OUT)/test_usb_msc $(ROOT)/usb/test/test_usb_msc.c $(ROOT)/usb/test/disk_model.c \
		$(ROOT)/usb/msc.c $(ROOT)/usb/files.c $(USB_FILES_SRC)
	@$(USB_FILES_TEST_OUT)/test_usb_msc
usb-files-host:
	@mkdir -p $(USB_FILES_TEST_OUT)
	@$(ROOT)/usb/test/usb_files_host.sh $(USB_FILES_TEST_OUT)
usb-files-clean:
	rm -rf $(USB_FILES_TEST_OUT)

# ---- USB-net stand (usbnet/, docs/USBNET.md): the X1 system with the net driver on USB (xHCI + usb-net) ----
#   make usbnet-intel            image -> out/usbnet/loader-intel-<policy>.img (needs build/x1/sdk and the
#                                X1 libvmm tree: make x1-intel once, or point X1_BUILD at a tree that has them)
#   make usbnet-intel-run        boot in QEMU+KVM with -device qemu-xhci -device usb-net: DHCP, ping, TCP (steps
#                                scripts/x1/steps/usbnet.json); USBNET_STEPS=scripts/x1/steps/usbnet-null.json
#                                for the null-host smoke test (no xHCI driver yet)
#   make usbnet-intel-shell      interactive console
#   USBNET_POLICY=ecm|rndis      which usb-net function the driver binds (configuration 1 / 2)
#   USBNET_XHCI_BAR/IRQ          what SeaBIOS gives qemu-xhci at 00:02.0 (check with `info pci`)
#   USBH_OBJS=...                the usbh.h implementation linked into the usb PD: usbh_xhci/xhci.o (A's xHCI host,
#                                usb/usbh_xhci.mk, default) or usbnet/usbh_null.o (no controller)
USBNET_POLICY      ?= ecm
USBNET_XHCI_BAR    ?= 0xfebf4000
USBNET_XHCI_IRQ    ?= 10
USBNET_ADAPTER_MAC ?= 52:54:00:aa:bb:01
USBNET_CLIENT_MAC  ?= 52:54:00:12:34:56
USBNET_SYS         := $(X1_BUILD)/usbnet-$(X1_CONFIG)-$(USBNET_POLICY)
USBNET_OUT         := $(ROOT)/out/usbnet
USBNET_IMG         := $(USBNET_OUT)/loader-intel-$(USBNET_POLICY)$(X1_SFX).img
USBNET_DISK        := $(USBNET_OUT)/blk_storage
USBNET_STEPS       ?= scripts/x1/steps/usbnet.json
USBNET_TIMEOUT     ?= 240
USBNET_TAG         ?=
USBH_OBJS          ?= usbh_xhci/xhci.o
USBNET_QEMU_DEV    := -drive file=$(USBNET_DISK),format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
	-device qemu-xhci,id=xhci,addr=0x2.0 -netdev user,id=n0 \
	-device usb-net,id=usbnet0,bus=xhci.0,netdev=n0,mac=$(USBNET_ADAPTER_MAC)
USBNET_HOTPLUG_STEPS ?= scripts/x1/steps/usbnet-hotplug.json

.PHONY: usbnet-intel usbnet-intel-run usbnet-intel-hotplug usbnet-intel-shell usbnet-stand-clean

usbnet-intel: $(USBNET_IMG)

$(USBNET_IMG): $(X1_LIBVMM)/.patched $(V5_LINUX) $(V5_INITRD) $(PYTHON_VENV) \
		$(wildcard usbnet/*.c usbnet/*.h usbnet/sddf/* usbnet/stand/* x1/*.c usb/*.c usb/*.h usb/*.mk usb/meta.py) v0/guest/net_client_init FORCE
	@test -f $(X1_KERNEL) || { echo "no $(X1_KERNEL): build the X1 SDK first (make x1-intel)"; exit 1; }
	@mkdir -p $(USBNET_SYS) $(USBNET_OUT)
	@[ ! $(X1_KERNEL) -nt $(USBNET_SYS)/loader.img ] || rm -f $(USBNET_SYS)/loader.img
	$(MAKE) -s -C $(USBNET_SYS) -f $(ROOT)/usbnet/stand/stand.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(X1_SDK) MICROKIT_BOARD=$(X1_BOARD) MICROKIT_CONFIG=$(X1_CONFIG) BUILD_DIR=$(USBNET_SYS) \
		LIBVMM=$(X1_LIBVMM) SDDF=$(X1_LIBVMM)/dep/sddf X1_SRC=$(ROOT)/x1 USBNET_SRC=$(ROOT)/usbnet \
		LINUX=$(V5_LINUX) INITRD=$(V5_INITRD) PYTHON=$(PYTHON_VENV) \
		"CLIENT_VM_USERLEVEL_INIT=blk_client_init $(ROOT)/v0/guest/net_client_init" \
		"X1_CFLAGS=$(X1_CFLAGS)" USBNET_POLICY=$(USBNET_POLICY) USBNET_XHCI_BAR=$(USBNET_XHCI_BAR) \
		USBNET_XHCI_IRQ=$(USBNET_XHCI_IRQ) USBNET_CLIENT_MAC=$(USBNET_CLIENT_MAC) "USBH_OBJS=$(USBH_OBJS)" \
		> $(USBNET_SYS)/build.log 2>&1 || { grep -E 'error|Error' $(USBNET_SYS)/build.log | head -40; exit 1; }
	cp $(USBNET_SYS)/loader.img $@
	cp $(X1_KERNEL) $(USBNET_OUT)/sel4_32$(X1_SFX).elf
	cp $(USBNET_SYS)/report.txt $(USBNET_OUT)/report-intel-$(USBNET_POLICY)$(X1_SFX).txt
	@ls -la $@

usbnet-intel-run:
	@test -f $(USBNET_IMG) || { echo "no $(USBNET_IMG): run 'make usbnet-intel' first"; exit 1; }
	@rm -f $(USBNET_DISK) && $(X1_LIBVMM)/dep/sddf/tools/mkvirtdisk $(USBNET_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x1/run_x86.py --img $(USBNET_IMG) --kernel $(USBNET_OUT)/sel4_32$(X1_SFX).elf \
		--accel $(X1_ACCEL) --cpu '$(X1_CPU)' --mem $(X1_MEM) \
		--steps $(USBNET_STEPS) --timeout $(USBNET_TIMEOUT) --http \
		--log $(USBNET_OUT)/run-intel-$(USBNET_POLICY)$(X1_SFX)$(USBNET_TAG).log \
		--result $(USBNET_OUT)/run-intel-$(USBNET_POLICY)$(X1_SFX)$(USBNET_TAG).json \
		-- $(USBNET_QEMU_DEV)

# Hot-plug: the full scenario, then 5 cycles of device_del / device_add of the adapter over QMP (the adapter is
# -device usb-net,id=usbnet0; the steps file carries the same MAC as USBNET_ADAPTER_MAC's default).
usbnet-intel-hotplug:
	@test -f $(USBNET_IMG) || { echo "no $(USBNET_IMG): run 'make usbnet-intel' first"; exit 1; }
	@rm -f $(USBNET_DISK) && $(X1_LIBVMM)/dep/sddf/tools/mkvirtdisk $(USBNET_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	python3 -I scripts/x1/run_x86.py --img $(USBNET_IMG) --kernel $(USBNET_OUT)/sel4_32$(X1_SFX).elf \
		--accel $(X1_ACCEL) --cpu '$(X1_CPU)' --mem $(X1_MEM) \
		--steps $(USBNET_HOTPLUG_STEPS) --timeout 600 --http \
		--log $(USBNET_OUT)/run-intel-hotplug-$(USBNET_POLICY)$(X1_SFX)$(USBNET_TAG).log \
		--result $(USBNET_OUT)/run-intel-hotplug-$(USBNET_POLICY)$(X1_SFX)$(USBNET_TAG).json \
		-- $(USBNET_QEMU_DEV)

usbnet-intel-shell:
	@test -f $(USBNET_IMG) || { echo "no $(USBNET_IMG): run 'make usbnet-intel' first"; exit 1; }
	@test -f $(USBNET_DISK) || $(X1_LIBVMM)/dep/sddf/tools/mkvirtdisk $(USBNET_DISK) 1 512 $(DISK_SIZE) GPT >/dev/null
	qemu-system-x86_64 -machine pc -accel $(X1_ACCEL) -cpu '$(X1_CPU)' -smp 1 -m size=$(X1_MEM) -nographic \
		-serial mon:stdio -vga none -kernel $(USBNET_OUT)/sel4_32$(X1_SFX).elf -initrd $(USBNET_IMG) $(USBNET_QEMU_DEV)

usbnet-stand-clean:
	rm -rf $(X1_BUILD)/usbnet-* $(USBNET_OUT)

# docs/KBD_CHAT.md: the PD keys' layout logic on the host (usb/keys_layout.c: set 1 and USB usages to EN/ЙЦУКЕН text,
# the toggles, Caps Lock, Backspace) — the two visit lines as the QEMU runs type them
.PHONY: keys-layout-test
keys-layout-test:
	$(CC) -std=gnu11 -Wall -Wextra -Wno-missing-field-initializers -Werror -Iusb -o $(BUILD)/test_keys_layout \
		usb/test_keys_layout.c usb/keys_layout.c && $(BUILD)/test_keys_layout

# ---- wdog: the chipset's hardware watchdog as a PD, for the demo node (docs/DEMO_NODE_WATCHDOG.md) ----------
#   make wdog-host-test     wdog/tco.c against a model of the chipset's TCO (host, ASan/UBSan)
#   make wdog-qemu          stand image: HPET timer + wdog + manager stub + hog -> out/wdog/loader.img (+ sel4_32.elf)
#   make wdog-qemu-run WDOG_SCN=b   one scenario on QEMU q35 (ICH9 TCO), KVM: PASS/FAIL (scripts/wdog/wdog_qemu.py)
#   make wdog-qemu-test     all scenarios: d (reset now), b (manager silent), c (hung system), ctl (NO_REBOOT strap:
#                           no reset), e (never alive: boot timeout), a (alive: no reset for WDOG_A_S, default 660 s)
#   WDOG_TCO_BASE / WDOG_RCBA   the machine's (q35 with SeaBIOS or OVMF: 0x660 / 0xfed1c000; the demo server: from its first
#                           boot's "wdog: the chipset has TCO v2 at …" line); WDOG_ALIVE_S / WDOG_BOOT_S timeouts
WDOG_BUILD     := $(BUILD)/wdog
WDOG_OUT       := $(ROOT)/out/wdog
WDOG_CONFIG    ?= debug
WDOG_SDK       ?= $(X1_SDK)
WDOG_SDDF      ?= $(X1_LIBVMM)/dep/sddf
WDOG_BOARD     ?= x86_64_generic_vtx
WDOG_KERNEL    := $(WDOG_SDK)/board/$(WDOG_BOARD)/$(WDOG_CONFIG)/elf/sel4_32.elf
WDOG_SYS       := $(WDOG_BUILD)/sys-$(WDOG_CONFIG)
WDOG_IMG       := $(WDOG_OUT)/loader.img
WDOG_TCO_BASE  ?= 0x660
WDOG_RCBA      ?= 0xfed1c000
WDOG_ALIVE_S   ?= 90
WDOG_BOOT_S    ?= 300
WDOG_CMOS_INDEX ?= $(shell cat $(ROOT)/hw/demo-node/cmos-index)
WDOG_CFG_IOPORT ?= own
WDOG_CMOS      ?= own
WDOG_NO_SDDF   ?=
WDOG_ACCEL     ?= kvm
WDOG_SCN       ?= b
WDOG_A_S       ?= 660
WDOG_RUN_OPTS  ?=
WDOG_SCNS      ?= d b c ctl e a

.PHONY: wdog-host-test wdog-qemu wdog-qemu-run wdog-qemu-test wdog-clean
wdog-host-test:
	@mkdir -p $(WDOG_BUILD)
	@cc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -o $(WDOG_BUILD)/tco_host \
		wdog/test/tco_host.c wdog/tco.c
	@$(WDOG_BUILD)/tco_host
	@cc -std=c11 -O1 -g -Wall -Wextra -Werror -Wno-format -fsanitize=address,undefined -DWDOG_NO_SDDF \
		-Iwdog/test/fake -Iwdog -o $(WDOG_BUILD)/print_host wdog/test/print_host.c
	@$(WDOG_BUILD)/print_host

wdog-qemu: $(WDOG_IMG)

$(WDOG_IMG): $(wildcard wdog/*.c wdog/*.h wdog/*.py wdog/*.mk wdog/stand/*.c) $(PYTHON_VENV) FORCE
	@test -f $(WDOG_KERNEL) || { echo "no kernel $(WDOG_KERNEL): make x1-intel first, or set WDOG_SDK="; exit 1; }
	@test -d $(WDOG_SDDF)/drivers || { echo "no sDDF tree $(WDOG_SDDF): make x1-intel first, or set WDOG_SDDF="; exit 1; }
	@mkdir -p $(WDOG_SYS) $(WDOG_OUT)
	$(MAKE) -s -C $(WDOG_SYS) -f $(ROOT)/wdog/wdog.mk -j$(JOBS) loader.img \
		MICROKIT_SDK=$(WDOG_SDK) MICROKIT_BOARD=$(WDOG_BOARD) MICROKIT_CONFIG=$(WDOG_CONFIG) BUILD_DIR=$(WDOG_SYS) \
		SDDF=$(WDOG_SDDF) WDOG_SRC=$(ROOT)/wdog PYTHON=$(PYTHON_VENV) WDOG_NO_SDDF=$(WDOG_NO_SDDF) \
		"WDOG_META_ARGS=--tco-base $(WDOG_TCO_BASE) --rcba $(WDOG_RCBA) --alive-s $(WDOG_ALIVE_S) --boot-s $(WDOG_BOOT_S) --cmos-index $(WDOG_CMOS_INDEX) --cfg-ioport $(WDOG_CFG_IOPORT) --cmos $(WDOG_CMOS)" \
		> $(WDOG_SYS)/build.log 2>&1 || { grep -E 'error|Error|assert' $(WDOG_SYS)/build.log | head -40; exit 1; }
	cp $(WDOG_SYS)/loader.img $@
	cp $(WDOG_KERNEL) $(WDOG_OUT)/sel4_32.elf
	cp $(WDOG_SYS)/report.txt $(WDOG_OUT)/report.txt
	@printf 'tco_base=%s rcba=%s alive_s=%s boot_s=%s cmos_index=%s cfg_ioport=%s cmos=%s no_sddf=%s\n' $(WDOG_TCO_BASE) $(WDOG_RCBA) \
		$(WDOG_ALIVE_S) $(WDOG_BOOT_S) $(WDOG_CMOS_INDEX) $(WDOG_CFG_IOPORT) $(WDOG_CMOS) $(WDOG_NO_SDDF) > $(WDOG_OUT)/BUILD.txt
	@ls -la $@

wdog-qemu-run:
	@test -f $(WDOG_IMG) || { echo "no $(WDOG_IMG): run 'make wdog-qemu' first"; exit 1; }
	python3 -I scripts/wdog/wdog_qemu.py --img $(WDOG_IMG) --kernel $(WDOG_OUT)/sel4_32.elf --accel $(WDOG_ACCEL) \
		--scenario $(WDOG_SCN) --alive-s $(WDOG_ALIVE_S) --boot-s $(WDOG_BOOT_S) --a-s $(WDOG_A_S) \
		--work $(WDOG_BUILD)/run-$(WDOG_SCN) --results $(WDOG_OUT)/results.jsonl $(WDOG_RUN_OPTS)

wdog-qemu-test:
	@set -e; for s in $(WDOG_SCNS); do $(MAKE) --no-print-directory wdog-qemu-run WDOG_SCN=$$s; done
	@echo "[wdog] all scenarios PASS"

# The boot fallback (docs/DEMO_NODE_BOOT.md): Ubuntu's signed shim + GRUB with hw/demo-node/45_uno_demo on a GPT disk
# image, OVMF, the stand image built with a 12 s alive timeout. Cases: off mismatch badimage maint healthy fail hang secureboot.
WDOG_GRUB_CASES ?= off mismatch badimage maint healthy fail locked-fail hang secureboot tco-nibble tco-chain tco-test tco-locked tco-mismatch
WDOG_GRUB_OUT   := $(ROOT)/out/wdog-grub
.PHONY: wdog-grub-test
wdog-grub-test:
	@$(MAKE) --no-print-directory wdog-qemu WDOG_ALIVE_S=12 WDOG_OUT=$(WDOG_GRUB_OUT) WDOG_BUILD=$(BUILD)/wdog-grub
	@set -e; for c in $(WDOG_GRUB_CASES); do python3 -I scripts/wdog/grub_qemu.py --img $(WDOG_GRUB_OUT)/loader.img \
		--kernel $(WDOG_GRUB_OUT)/sel4_32.elf --case $$c --work $(BUILD)/wdog-grub/run-$$c \
		--results $(WDOG_GRUB_OUT)/results.jsonl; done
	@echo "[grub] all cases PASS"

wdog-clean:
	rm -rf $(WDOG_BUILD) $(WDOG_OUT) $(BUILD)/wdog-grub $(WDOG_GRUB_OUT)
