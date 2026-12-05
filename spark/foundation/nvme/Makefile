# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Foundation NVMe stand on seL4 (README.md; M1_SPEC §13). From this directory:
#   make                      image for QEMU q35 with VT-d: build/fnd-nvme-debug/loader.img (repo root build/)
#   make run                  the same, booted in QEMU TCG; waits for the client's verdict, checks the disk
#   make run IOMMU=0          development only: no IO address space, QEMU without intel-iommu
#   make run CONFIG=release   release kernel (no kernel prints)
#   make run RUN_ARGS=--fresh new disk image (the marker and generation start over)
#   make run FND_META_EXTRA=--fault-flush RUN_ARGS=--expect-timeout   the timeout path: FLUSH is dropped on purpose
#   make SOAK=1000 && make run SOAK=1000 RUN_ARGS="--kill-after-ms 2500"   power cut in the middle of 1000 commit cycles
#   make run FND_DEADMAN=4 RUN_ARGS=--expect-reset      the dead-man PD resets the machine after 4 s (QEMU -no-reboot)
#   make run FND_COM=0x2f8 RUN_ARGS=--com2              console on COM2 (the Intel node's SOL port)
#   make run RUN_ARGS="--partition-name other --expect-no-partition"   no GPT partition of the client's name: virt refuses
#   make run FND_STORAGE=1    the Storage PD (Rust) over the NVMe driver + the Guardian test PD: FND-STORE: PASS
#   make run RO=1             read-only image: not one WRITE/FLUSH; run.sh checks the partition's hash is unchanged
#   make hw-variant FND_NVME_BDF=.. FND_NVME_BAR0=.. [FND_PARTITION_NAME=uno-fnd]   the Intel node's image in the engine's
#                             /boot/uno-vmm/<variant>/ format (release, COM2, dead-man): build/hw/fnd-nvme/
#   make fragment FRAG_OUT=DIR  the blk subsystem + Storage PD as a fragment of the Spark cell system (below)
# Toolchains come from scripts/host.sh (clang, ld.lld, the Microkit SDK). The kernel: the patched SDK of
# cells/scripts/make-sdk.sh if it is built (our x86_64 kernel, IOMMU status record), else the upstream SDK.
# sDDF: the pinned tree (FND_SDDF_REV, the engine's pin) at FND_SDDF, copied into the build directory and
# patched with patches/*.patch - the tree itself is never modified.
ROOT := $(abspath ../..)
include $(ROOT)/scripts/host.mk
CONFIG ?= debug
IOMMU ?= 1
FND_SDDF ?= $(SPARK_VENDOR_HOST)/sddf-fnd/sddf
FND_SDDF_REV := 1fb88897e84f3634e701c6e4a9fc9fe689ac7fbd
SDK ?= $(if $(wildcard $(SPARK_CELLS_SDK)/board/x86_64_generic/$(CONFIG)/elf/sel4_32.elf),$(SPARK_CELLS_SDK),$(SPARK_MICROKIT_SDK))
PYTHON ?= $(SPARK_SDF_PYTHON)
SOAK ?= 0
# FND_STORAGE=1: the Storage PD (Rust, crates/uno-storage-pd-microkit) + the Guardian test PD instead of client.c
FND_STORAGE ?= 0
# STORE_BATCHES: batches per generation of the Guardian test PD (FND_STORAGE=1); many of them make a run long enough
# for a power cut in the middle of the appends (make run FND_STORAGE=1 STORE_BATCHES=3000 RUN_ARGS="--kill-after-ms 1500")
STORE_BATCHES ?= 50
# FND_GUARDIAN=rust: the Rust Guardian PD (crates/uno-guardian-pd: uno-guardian-core's store over fnd-log) instead of
# the C test PD; FND_GUARD_COMMITS / FND_GUARD_ROWS — its generation (commits, rows per commit); verdict FND-GUARD:
FND_GUARDIAN ?= c
FND_GUARD_COMMITS ?= 50
FND_GUARD_ROWS ?= 4
FND_GUARD_HEAP_MIB ?= 64
FND_STORAGE_HEAP_MIB ?= 64
# The cell system's Storage PD (`fragment`): a checkpoint is assembled whole and copied (~3 x the snapshot), so
# 64 MiB bricked a node at a ~22 MB snapshot (emulator) — 128 until the checkpoint streams.
FND_FRAGMENT_STORAGE_HEAP_MIB ?= 128
# The Storage PD's system parameters (meta.py --storage → .fnd_storage_config): journal geometry on a blank
# partition, checkpoint policy, snapshot frame, and whether a blank partition may be formatted (0 = never).
FND_SEG_BLOCKS ?= 64
FND_MIRROR_BLOCKS ?= 16
FND_CKPT_MIB ?= 4
FND_CKPT_BATCHES ?= 10000
FND_SNAP_CHUNK_KIB ?= 64
FND_FORMAT_BLANK ?= 1
FND_STORAGE_ARGS := --seg-blocks $(FND_SEG_BLOCKS) --mirror-blocks $(FND_MIRROR_BLOCKS) --ckpt-mib $(FND_CKPT_MIB) --ckpt-batches $(FND_CKPT_BATCHES) --snap-chunk-kib $(FND_SNAP_CHUNK_KIB) $(if $(filter 0,$(FND_FORMAT_BLANK)),--no-format-blank,)
FND_STORAGE_TAG := $(if $(filter 64,$(FND_SEG_BLOCKS)),,-seg$(FND_SEG_BLOCKS))$(if $(filter 16,$(FND_MIRROR_BLOCKS)),,-mir$(FND_MIRROR_BLOCKS))$(if $(filter 4,$(FND_CKPT_MIB)),,-ckpt$(FND_CKPT_MIB))$(if $(filter 10000,$(FND_CKPT_BATCHES)),,-ckptb$(FND_CKPT_BATCHES))$(if $(filter 64,$(FND_SNAP_CHUNK_KIB)),,-snap$(FND_SNAP_CHUNK_KIB))$(if $(filter 0,$(FND_FORMAT_BLANK)),-noformat,)
# RO=1: the client never writes (read-only image for a machine whose disk is not ours yet)
RO ?= 0
# STORM=N: client.c sends N more FLUSHes one at a time after the error paths and counts the answers (with
# FND_META_EXTRA=--fault-flush-all every one times out: 3 resets in a row, then the controller is marked failed)
STORM ?= 0
FND_CLIENT_CFLAGS := -DFND_SOAK_CYCLES=$(SOAK) -DFND_READ_ONLY=$(RO) -DFND_STORE_BATCHES=$(STORE_BATCHES) -DFND_FLUSH_STORM=$(STORM)
# Where QEMU q35 puts `-device nvme,addr=0x4.0`; on hardware: lspci -v (BAR0) and the INTx pin
FND_NVME_BDF ?= 00:04.0
FND_NVME_BAR0 ?= 0xfebd4000
FND_NVME_IRQ_PIN ?= 10
# msix (default): one MSI-X entry -> seL4 MSI handler; intx: the IOAPIC pin above
FND_IRQ ?= msix
FND_PARTITION ?= 0
# the client's GPT partition by name (patch 0007); '' = the index FND_PARTITION (no trailing blanks: make keeps them)
FND_PARTITION_NAME ?= uno-fnd
FND_DOMAIN ?= $(if $(FRAG_OUT),17,1)
# Console UART (0x3f8 COM1; 0x2f8 COM2 = the Intel node's serial-over-LAN) and the dead-man PD (seconds; 0 = none)
FND_COM ?= 0x3f8
FND_DEADMAN ?= 0
# One build directory per combination of options (the system file and the config sections differ)
BUILD := $(ROOT)/build/fnd-nvme-$(CONFIG)$(if $(filter 0,$(IOMMU)),-noiommu,)$(if $(findstring fault-flush,$(FND_META_EXTRA)),-faultflush$(if $(findstring fault-flush-all,$(FND_META_EXTRA)),all,),)$(if $(filter 0,$(STORM)),,-storm$(STORM))$(if $(filter 0,$(SOAK)),,-soak$(SOAK))$(if $(filter intx,$(FND_IRQ)),-intx,)$(if $(filter 0x3f8,$(FND_COM)),,-com$(FND_COM))$(if $(filter 0,$(FND_DEADMAN)),,-deadman$(FND_DEADMAN))$(if $(filter 0,$(RO)),,-ro)$(if $(filter 0,$(FND_STORAGE)),,-store$(if $(filter 50,$(STORE_BATCHES)),,$(STORE_BATCHES))$(FND_STORAGE_TAG)$(if $(filter rust,$(FND_GUARDIAN)),-rguard$(if $(filter 50,$(FND_GUARD_COMMITS)),,$(FND_GUARD_COMMITS))$(if $(filter 4,$(FND_GUARD_ROWS)),,x$(FND_GUARD_ROWS)),))
# make fragment FRAG_OUT=DIR [FND_DOMAIN=17 FND_NVME_BDF=.. FND_NVME_BAR0=.. FND_PARTITION_NAME=..]: not the stand but the
# blk subsystem + Storage PD fragment of the Spark cell system (docs/DATA_LINK.md §5.2; cell-system/Makefile
# SPARK_STORAGE=1 is the caller): DIR gets blk_driver.elf, blk_virt.elf, timer_driver.elf, storage.elf and
# fragment.xml for cell-system/gen_system.py blk=DIR. The NVMe's IO address space is the engine's domain 17 by
# default (the engine's IOMMU plan: 1-15 its VMs, 16 netlog's NIC, 17 the NVMe); the IOMMU status record is
# netlog's nl_iommu region (FND_IOMMU_STATUS_MR); FND_PADDR_TOP is sdfgen's top of physical memory for the
# fixed-address DMA regions (0x70000000 fits a 2 GiB QEMU and any server). Builds in DIR/build.
FRAG_OUT ?=
FND_IOMMU_STATUS_MR ?= nl_iommu
FND_PADDR_TOP ?= 0x70000000
ifneq ($(FRAG_OUT),)
BUILD := $(abspath $(FRAG_OUT))/build
FND_STORAGE := 1
FND_GUARDIAN := rust
endif
# The IOMMU status record exists only in the patched SDK
IOMMU_STATUS ?= $(if $(filter $(SDK),$(SPARK_CELLS_SDK)),1,0)
META_ARGS := --irq $(FND_IRQ) $(if $(filter 0,$(IOMMU)),--no-iommu --allow-no-iommu,--iommu --domain $(FND_DOMAIN)) $(if $(filter 1,$(IOMMU_STATUS)),--iommu-status,) $(FND_META_EXTRA)
PATCHES := $(sort $(wildcard patches/*.patch))
export FND_SDDF SDK CONFIG

.PHONY: all run clean info hw-variant fragment FORCE
all: $(BUILD)/loader.img

info:
	@echo "SDK=$(SDK)"; echo "FND_SDDF=$(FND_SDDF)"; echo "PYTHON=$(PYTHON)"; echo "BUILD=$(BUILD)"; echo "META_ARGS=$(META_ARGS)"

$(BUILD)/sddf/.fnd-patched: $(PATCHES) Makefile
	@test -d "$(FND_SDDF)/drivers/blk/nvme" || { echo "no sDDF at $(FND_SDDF) (README.md: the pin is $(FND_SDDF_REV))" >&2; exit 1; }
	@if [ -e "$(FND_SDDF)/.git" ]; then rev=$$(git -C "$(FND_SDDF)" rev-parse HEAD); \
	    [ "$$rev" = "$(FND_SDDF_REV)" ] || { echo "sDDF at $(FND_SDDF) is $$rev, the pin is $(FND_SDDF_REV)" >&2; exit 1; }; fi
	rm -rf $(BUILD)/sddf && mkdir -p $(BUILD)
	cp -a "$(FND_SDDF)/." $(BUILD)/sddf && rm -rf $(BUILD)/sddf/.git
	@for p in $(PATCHES); do (cd $(BUILD)/sddf && patch -p1 -F0 -s < "$(abspath $$p)") || exit 1; echo "applied $$p"; done
	touch $@

$(BUILD)/loader.img: $(BUILD)/sddf/.fnd-patched nvme.mk FORCE
	rm -f $@
	cp nvme.mk $(BUILD)/Makefile
	$(MAKE) -C $(BUILD) MICROKIT_SDK=$(SDK) MICROKIT_CONFIG=$(CONFIG) SDDF=$(BUILD)/sddf BUILD_DIR=$(BUILD) \
	    FND_TOP=$(abspath .) PYTHON=$(PYTHON) FND_PARTITION=$(FND_PARTITION) FND_PARTITION_NAME='$(FND_PARTITION_NAME)' FND_NVME_BDF=$(FND_NVME_BDF) \
	    FND_NVME_BAR0=$(FND_NVME_BAR0) FND_NVME_IRQ_PIN=$(FND_NVME_IRQ_PIN) FND_META_ARGS="$(META_ARGS)" \
	    FND_CLIENT_CFLAGS="$(FND_CLIENT_CFLAGS)" FND_COM=$(FND_COM) FND_DEADMAN=$(FND_DEADMAN) FND_STORAGE=$(FND_STORAGE) FND_STORAGE_ARGS="$(FND_STORAGE_ARGS)" FND_GUARDIAN=$(FND_GUARDIAN) FND_GUARD_COMMITS=$(FND_GUARD_COMMITS) FND_GUARD_ROWS=$(FND_GUARD_ROWS) FND_GUARD_HEAP_MIB=$(FND_GUARD_HEAP_MIB) FND_STORAGE_HEAP_MIB=$(FND_STORAGE_HEAP_MIB) \
	    FND_CARGO_TARGET_DIR=$(or $(CARGO_TARGET_DIR),$(ROOT)/target) loader.img

fragment: $(BUILD)/sddf/.fnd-patched nvme.mk FORCE
	@test -n "$(FRAG_OUT)" || { echo "fragment: set FRAG_OUT=<directory for the cell-system fragment>" >&2; exit 2; }
	cp nvme.mk $(BUILD)/Makefile
	$(MAKE) -C $(BUILD) MICROKIT_SDK=$(SDK) MICROKIT_CONFIG=$(CONFIG) SDDF=$(BUILD)/sddf BUILD_DIR=$(BUILD) \
	    FND_TOP=$(abspath .) PYTHON=$(PYTHON) FND_PARTITION=$(FND_PARTITION) FND_PARTITION_NAME='$(FND_PARTITION_NAME)' FND_NVME_BDF=$(FND_NVME_BDF) \
	    FND_NVME_BAR0=$(FND_NVME_BAR0) FND_NVME_IRQ_PIN=$(FND_NVME_IRQ_PIN) FND_META_ARGS="$(META_ARGS)" \
	    FND_STORAGE=1 FND_STORAGE_ARGS="$(FND_STORAGE_ARGS)" FND_GUARDIAN=rust FND_STORAGE_HEAP_MIB=$(FND_FRAGMENT_STORAGE_HEAP_MIB) \
	    FND_IOMMU_STATUS_MR=$(FND_IOMMU_STATUS_MR) FND_PADDR_TOP=$(FND_PADDR_TOP) FRAG_OUT=$(abspath $(FRAG_OUT)) \
	    FND_CARGO_TARGET_DIR=$(or $(CARGO_TARGET_DIR),$(ROOT)/target) fragment

run: all
	./run.sh $(BUILD) $(if $(filter 0,$(IOMMU)),--no-iommu,) $(if $(filter 0,$(FND_STORAGE)),,--store) $(RUN_ARGS)

clean:
	rm -rf $(BUILD)

# hw-variant: the hardware image, in hw.mk (with the engine's hw/ kit, not in the open tree)
-include $(ROOT)/foundation/nvme/hw.mk

FORCE:
