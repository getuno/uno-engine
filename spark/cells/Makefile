# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark cells spike: dynamic seL4 protection domains ("cells") created by a cell
# manager PD at run time. Own build, own Cargo workspace (cell-wasm), own target dir.
#
#   scripts/make-sdk.sh                     # once: patched Microkit SDK (tool + capDL initialiser)
#   make run                                # aarch64, debug kernel, trivial cells only
#   make run CONFIG=release WASM=1          # + Wasmtime cells (numbers: release)
#   make run BOARD=x86_64_generic WASM=1
#   make clean                              # removes out/ and target-cells/cell-wasm only
#
# Hardware bring-up options (x86_64 only; hw/BLACKBOX.md, scripts/hw-artifacts.sh):
#   SPARK_COM_PORT=0x2f8   console 16550 of release builds (default 0x3f8 = COM1); the PD programs
#                          it itself. Debug kernels print through the kernel: there the port is the
#                          kernel command line's debug_port, and this option changes nothing.
#   SPARK_BLACKBOX=1       tee the console into the RAM window SPARK_BB_PHYS (SPARK_BB_SIZE bytes;
#                          GRUB must hide it with cutmem) and reset the machine at the end of the run
#   SPARK_FB=0xfa000000    also draw the console on the screen: linear framebuffer at that physical
#                          address (SPARK_FB_W/H/STRIDE/BPP if GRUB passes no mode), page holds
#                          SPARK_FB_PAGE_HOLD_MS, final summary page SPARK_FB_FINAL_HOLD_MS, then reset
#   SPARK_VARIANT=name     shown in the screen header
#   SPARK_NET=1            add the netlog PD: the console also over UDP (netlog/client.py), remote reset;
#                          addresses and the NIC's place are SPARK_NET_* (netlog/netlog.mk)
#   make hw-artifacts      (top level, hw/targets.mk) build/hw/<variant>/ for the real server
BOARD  ?= qemu_virt_aarch64
CONFIG ?= debug
WASM   ?= 0
SPARK_COM_PORT ?= 0x3f8
SPARK_BLACKBOX ?= 0
SPARK_BB_PHYS  ?= 0x800000000
SPARK_BB_SIZE  ?= 0x1000000
# rehearsal only, never for hardware: 1 = a failed test, 2 = a fatal error, 3 = a 4 KiB log, 4 = PD fault (blackbox.h)
SPARK_BB_SELFTEST ?= 0
SPARK_FB       ?=
SPARK_FB_W     ?= 1024
SPARK_FB_H     ?= 768
SPARK_FB_STRIDE ?= 4096
SPARK_FB_BPP   ?= 32
SPARK_FB_PAGE_HOLD_MS ?= 6000
SPARK_FB_FINAL_HOLD_MS ?= 120000
SPARK_VARIANT  ?= spike-$(CONFIG)
# Hardware batch 1 (manager/b1.h, docs/HW_BATCH_SPARK_1.md): SPARK_B1=1 (needs SPARK_FB, no black box) adds the
# batch's measurements, report pages with a data block and the watchdog PD that owns the machine reset.
#   SPARK_B1_PAGE_HOLD_MS / SPARK_B1_FINAL_HOLD_MS   how long a report page / the final page stays
#   SPARK_B1_KLOG=<phys>   also show the kernel boot log the debug-log kernel left in this RAM window
SPARK_B1       ?= 0
SPARK_B1_PAGE_HOLD_MS ?= 12000
SPARK_B1_FINAL_HOLD_MS ?= 40000
SPARK_B1_KLOG  ?=
SPARK_B1_KLOG_SIZE ?= 0x200000
#   SPARK_B1_ROLE=1        first manager of the two-manager image (system/gen_b1_all.py): hands over, does not show
SPARK_B1_ROLE  ?= 0
#   SPARK_B1_SELFTEST_HANG=1   rehearsal only: the manager hangs after its self-test (watchdog check)
SPARK_B1_SELFTEST_HANG ?=
#   SPARK_B1_SELFTEST_DMA=1    rehearsal only: two made-up "IOMMU: DMA ..." lines after the kernel's log (b1klog.h)
SPARK_B1_SELFTEST_DMA ?=
#   SPARK_Q3A_REPS=N       runs per mode of the Q3a experiment (cells/manager/cellmgr.c); 0: skip it
SPARK_Q3A_REPS ?= 20
SPARK_NET      ?= 0
ROOT   := $(abspath ..)
# Host-dependent paths (macOS keeps everything directly under vendor/, a Linux host has
# its host binaries under vendor/linux-x86_64/): scripts/host.mk
include $(ROOT)/scripts/host.mk
WASMTIME_CLI ?= $(SPARK_WASMTIME_CLI)
SDK    ?= $(SPARK_CELLS_SDK)
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
OUT    := out/$(BOARD)-$(CONFIG)$(if $(filter 1,$(WASM)),-wasm,)$(if $(filter-out 0x3f8,$(SPARK_COM_PORT)),-com$(SPARK_COM_PORT),)$(if $(filter 1,$(SPARK_BLACKBOX)),-bb,)$(if $(filter-out 0,$(SPARK_BB_SELFTEST)),-bbtest$(SPARK_BB_SELFTEST),)$(if $(SPARK_FB),-fb$(SPARK_FB),)$(if $(filter 1,$(SPARK_B1)),-b1,)$(if $(SPARK_B1_KLOG),-klog,)$(if $(filter-out 0,$(SPARK_B1_ROLE)),-role$(SPARK_B1_ROLE),)$(if $(SPARK_B1_SELFTEST_HANG),-hangtest,)$(if $(filter 1,$(SPARK_NET)),-net,)
LD     := $(ROOT)/tools/ld.lld
export CARGO_TARGET_DIR := $(ROOT)/target-cells

ifeq ($(BOARD),x86_64_generic)
  ARCH := x86_64
  CC := clang -target x86_64-none-elf
  CFLAGS_ARCH := -march=x86-64 -mtune=generic -mno-red-zone
  RUST_TARGET := x86_64-unknown-none
else
  ARCH := aarch64
  CC := clang -target aarch64-none-elf
  CFLAGS_ARCH := -mstrict-align
  RUST_TARGET := aarch64-unknown-none
endif
UART := $(if $(filter release,$(CONFIG)),uart,nouart)
CFLAGS := -nostdlib -ffreestanding -fno-pic -fno-stack-protector -O2 -Wall -Wextra -Werror -Wno-unused-function \
          -Iinclude -I$(BOARD_DIR)/include $(CFLAGS_ARCH)

ifeq ($(filter $(SPARK_COM_PORT),0x3f8 0x2f8 0x3e8 0x2e8),)
  $(error SPARK_COM_PORT=$(SPARK_COM_PORT): use 0x3f8 (COM1), 0x2f8 (COM2), 0x3e8 or 0x2e8)
endif
ifeq ($(ARCH),x86_64)
  HW_CFLAGS := -DSPARK_COM_PORT=$(SPARK_COM_PORT)
  SYS_ARGS := com=$(SPARK_COM_PORT)
  ifeq ($(SPARK_BLACKBOX),1)
    HW_CFLAGS += -DSPARK_BLACKBOX=1 -DSPARK_BB_PHYS=$(SPARK_BB_PHYS)ull -DSPARK_BB_SIZE=$(SPARK_BB_SIZE)ull \
                 -DSPARK_BB_SELFTEST=$(SPARK_BB_SELFTEST)
    SYS_ARGS += bb=$(SPARK_BB_PHYS),$(SPARK_BB_SIZE)
  endif
  ifneq ($(SPARK_FB),)
    HW_CFLAGS += -DSPARK_FB=$(SPARK_FB) -DSPARK_FB_W=$(SPARK_FB_W) -DSPARK_FB_H=$(SPARK_FB_H) \
                 -DSPARK_FB_STRIDE=$(SPARK_FB_STRIDE) -DSPARK_FB_BPP=$(SPARK_FB_BPP) \
                 -DSPARK_FB_PAGE_HOLD_MS=$(SPARK_FB_PAGE_HOLD_MS)ull -DSPARK_FB_FINAL_HOLD_MS=$(SPARK_FB_FINAL_HOLD_MS)ull \
                 '-DSPARK_VARIANT="$(SPARK_VARIANT)"'
    SYS_ARGS += fb=$(SPARK_FB),$(shell echo $$(( $(SPARK_FB_STRIDE) * $(SPARK_FB_H) )))
  endif
  ifeq ($(SPARK_B1),1)
    HW_CFLAGS += $(if $(SPARK_B1_SELFTEST_HANG),-DSPARK_B1_SELFTEST_HANG=1 -DSPARK_B1_HUNG_HOLD_MS=10000ull,)
    HW_CFLAGS += -DSPARK_B1=1 -DSPARK_B1_ROLE=$(SPARK_B1_ROLE) -DSPARK_B1_PAGE_HOLD_MS=$(SPARK_B1_PAGE_HOLD_MS)ull -DSPARK_B1_FINAL_HOLD_MS=$(SPARK_B1_FINAL_HOLD_MS)ull
    HW_CFLAGS += -DSPARK_Q3A_REPS=$(SPARK_Q3A_REPS)
    HW_CFLAGS += $(if $(SPARK_B1_SELFTEST_DMA),-DSPARK_B1_SELFTEST_DMA=1,)
    SYS_ARGS += b1=only
    ifneq ($(SPARK_B1_KLOG),)
      HW_CFLAGS += -DSPARK_B1_KLOG=1 -DSPARK_B1_KLOG_PHYS=$(SPARK_B1_KLOG)ull -DSPARK_B1_KLOG_SIZE=$(SPARK_B1_KLOG_SIZE)ull
      SYS_ARGS += klog=$(SPARK_B1_KLOG),$(SPARK_B1_KLOG_SIZE)
    endif
  endif
  ifeq ($(SPARK_NET),1)
    HW_CFLAGS += -DSPARK_NET=1 -I$(ROOT)/netlog
    NET_BUILD := $(OUT)
    SYS_ARGS += net=$(OUT)/netlog.json
  endif
  ifeq ($(SPARK_B1)$(SPARK_NET),11)
    # one owner of the reset ports per image: with the batch's watchdog in the image it is the watchdog,
    # and netlog asks it (docs/NET_I350_PLAN.md, "who resets the machine")
    SPARK_NET_RESET := watchdog
  endif
else ifneq ($(SPARK_COM_PORT)$(SPARK_BLACKBOX)$(SPARK_FB)$(SPARK_NET),0x3f800)
  $(error SPARK_COM_PORT, SPARK_BLACKBOX, SPARK_FB and SPARK_NET are x86_64-only)
endif
# The options are not in any file name of a source, so record them: a change rebuilds the manager.
HW_OPTS := com=$(SPARK_COM_PORT) bb=$(SPARK_BLACKBOX) bb_phys=$(SPARK_BB_PHYS) bb_size=$(SPARK_BB_SIZE) bb_test=$(SPARK_BB_SELFTEST) \
           fb=$(SPARK_FB) fb_mode=$(SPARK_FB_W)x$(SPARK_FB_H)x$(SPARK_FB_BPP)/$(SPARK_FB_STRIDE) \
           fb_hold=$(SPARK_FB_PAGE_HOLD_MS)/$(SPARK_FB_FINAL_HOLD_MS) variant=$(SPARK_VARIANT) \
           b1=$(SPARK_B1) role=$(SPARK_B1_ROLE) hang=$(SPARK_B1_SELFTEST_HANG) b1_hold=$(SPARK_B1_PAGE_HOLD_MS)/$(SPARK_B1_FINAL_HOLD_MS) klog=$(SPARK_B1_KLOG),$(SPARK_B1_KLOG_SIZE) net=$(SPARK_NET) q3a=$(SPARK_Q3A_REPS) dmatest=$(SPARK_B1_SELFTEST_DMA)

# Must match cell-wasm/src/lib.rs::config() (same list as WT_FLAGS in the root Makefile).
WT_FLAGS := --target $(RUST_TARGET) -O signals-based-traps=n -O memory-reservation=0 \
            -O memory-guard-size=0 -O memory-reservation-for-growth=0 \
            -O memory-init-cow=n -W concurrency-support=n -W threads=n -W shared-everything-threads=n \
            -W component-model=n -W gc-support=n -W gc=n -W function-references=n -W exceptions=n -W stack-switching=n
GUEST_WASM := $(CARGO_TARGET_DIR)/guest/wasm32-unknown-unknown/release/spark_guest_hello.wasm

IMAGES := $(OUT)/cellmgr.elf $(OUT)/cell_trivial.elf
ifeq ($(WASM),1)
  IMAGES += $(OUT)/cell_wasm.elf $(OUT)/module.cwasm
endif
ifeq ($(SPARK_B1),1)
  IMAGES += $(OUT)/b1wdog.elf
endif

ifeq ($(SPARK_NET),1)
  IMAGES += $(OUT)/netlog.elf $(OUT)/netlog.json
endif

.PHONY: all run clean FORCE
all: $(OUT)/loader.img

ifeq ($(SPARK_NET),1)
include $(ROOT)/netlog/netlog.mk
endif

$(OUT)/hw-options: FORCE
	@mkdir -p $(OUT)
	@echo '$(HW_OPTS)' | cmp -s - $@ || echo '$(HW_OPTS)' > $@

$(OUT)/cellmgr.elf: manager/cellmgr.c manager/arch.h manager/serial16550.h manager/blackbox.h manager/x86hw.h \
                    manager/fbcon.h manager/font8x16.h manager/b1.h manager/b1_fields.def manager/b1klog.h \
                    include/cell_abi.h Makefile $(ROOT)/netlog/logring.h $(OUT)/hw-options
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(HW_CFLAGS) -c manager/cellmgr.c -o $(OUT)/cellmgr.o
	$(LD) -L$(BOARD_DIR)/lib $(OUT)/cellmgr.o -lmicrokit -Tmicrokit.ld -o $@

$(OUT)/b1wdog.elf: manager/b1wdog.c manager/b1.h manager/b1_fields.def manager/fbcon.h manager/x86hw.h \
                   manager/font8x16.h Makefile $(ROOT)/netlog/logring.h $(OUT)/hw-options
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(HW_CFLAGS) -c manager/b1wdog.c -o $(OUT)/b1wdog.o
	$(LD) -L$(BOARD_DIR)/lib $(OUT)/b1wdog.o -lmicrokit -Tmicrokit.ld -o $@

$(OUT)/cell_trivial.elf: cell/trivial.c cell/crt0_$(ARCH).S cell/cell.ld include/cell_abi.h Makefile
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c cell/crt0_$(ARCH).S -o $(OUT)/crt0.o
	$(CC) $(CFLAGS) -c cell/trivial.c -o $(OUT)/trivial.o
	$(LD) --gc-sections -T cell/cell.ld $(OUT)/crt0.o $(OUT)/trivial.o -o $@

# Wasmtime cell: Rust staticlib (own workspace) + C shim for the seL4 system calls.
$(OUT)/cell_wasm.elf: FORCE cell/crt0_$(ARCH).S cell/cell.ld cell/sel4_shim.c
	mkdir -p $(OUT)
	cd cell-wasm && cargo build --release --target $(RUST_TARGET)
	$(CC) $(CFLAGS) -c cell/crt0_$(ARCH).S -o $(OUT)/crt0.o
	$(CC) $(CFLAGS) -c cell/sel4_shim.c -o $(OUT)/sel4_shim.o
	$(LD) --gc-sections -T cell/cell.ld $(OUT)/crt0.o $(OUT)/sel4_shim.o \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_cell_wasm.a -o $@

$(OUT)/module.cwasm: $(GUEST_WASM)
	mkdir -p $(OUT)
	$(WASMTIME_CLI) compile $(WT_FLAGS) $(GUEST_WASM) -o $@

# S0's test guest (guest/hello: noop, run = primes + spark.log, fib), built into our target dir.
$(GUEST_WASM):
	cd $(ROOT)/guest/hello && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR)/guest cargo build --release --locked

$(OUT)/loader.img: $(IMAGES) system/gen_system.py $(ROOT)/netlog/netcfg.py $(SDK)/bin/microkit $(OUT)/hw-options
	python3 -I system/gen_system.py $(ARCH) $(UART) $(if $(filter 1,$(WASM)),wasm,nowasm) $(SYS_ARGS) > $(OUT)/cells.system
	cd $(OUT) && MICROKIT_SDK=$(SDK) $(SDK)/bin/microkit cells.system --search-path . --board $(BOARD) \
	    --config $(CONFIG) -o loader.img -r report.txt

run: all
	scripts/run-qemu.sh $(OUT) $(ARCH) $(or $(TIMEOUT),600)

clean:
	rm -rf out $(CARGO_TARGET_DIR)/aarch64-unknown-none $(CARGO_TARGET_DIR)/x86_64-unknown-none $(CARGO_TARGET_DIR)/release
