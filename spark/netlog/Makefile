# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark netlog PD: console over UDP on the Intel I350 / 82576.
#
# The PD itself is normally built through netlog.mk by hello/Makefile and cells/Makefile (SPARK_NET=1):
#   make -C netlog BUILD_DIR=<abs dir> BOARD_DIR=<abs SDK board/config dir> NETCFG=<abs netlog.json> NETKEY=<abs key file>
#     -> $(BUILD_DIR)/netlog.elf   (objects and the generated netlog_cfg.h, which holds the HMAC key,
#                                   stay in $(BUILD_DIR)/netlog-obj, mode 700)
#
# Checks (x86_64, the patched SDK from cells/scripts/make-sdk.sh; QEMU q35 + intel-iommu + igb at 02:00.0;
# QEMU_ACCEL=kvm for KVM instead of TCG; NETCHECK_PORT=41100 is the first of three local UDP ports):
#   make -C netlog test           host tests: SHA-256/HMAC vectors, rings, protocol, 3 million garbage frames
#                                 (ASan + UBSan; binary in $(TEST_DIR), default ../build/netlog-test)
#   make -C netlog fuzz-smoke     the fuzz targets netlog_rx, netlog_tx (fuzz/) over their corpus and a fixed
#                                 set of mutations, no libFuzzer needed (ASan + UBSan); deep runs: fuzz/run.sh
#   make -C netlog check          THE check: cells spike (release kernel, WASM) with SPARK_NET=1; client.py
#                                 reads the whole console over the forwarded UDP port, 13/13, RESET ends QEMU
#   make -C netlog check-hello    the same with the hello PD on a debug kernel
#   make -C netlog check-wire     a hardware server's addresses (RFC 5737 examples) on a wire played by check.py: gateway, client
#                                 outside the subnet, garbage, forged and replayed packets, ARP poisoning
#   make -C netlog check-ownerreset  the spike with an end-of-run reset: the manager asks netlog, which
#                                 resets once the (reading-only) client has the end of the log
#   make -C netlog check-b1net    hardware batch 1 (watchdog PD, report pages) together with the network console:
#                                 the watchdog owns the reset ports, a client's RESET goes through it
#   make -C netlog check-deadman  nobody talks to it: netlog resets the machine after SPARK_NET_DEADMAN_S
#   make -C netlog check-dmafault receive buffers outside the IOSpace: the kernel reports IOMMU faults
#   make -C netlog check-msix     MSI-X through <irq pcidev=...>: 3 of 3 software interrupts delivered
#   make -C netlog check-all      all of the above
#   make -C netlog check-noiommu  the kernel runs without an IOMMU (the machine has none; it has one and the
#                                 kernel is told disable_iommu): netlog says so and never starts the NIC
#   make -C netlog check-iommu4   hello + the DMA-fault mutant over 4-level VT-d tables, as some servers' IOMMUs
#                                 requires: needs the test-only SDK built by ./iommu4-sdk.sh (see there)
ROOT := $(abspath ..)
TEST_DIR ?= $(ROOT)/build/netlog-test
HOSTCC ?= cc
SRCS := netlog.c igb.c proto.c sha256.c
HDRS := $(wildcard *.h freestanding/*.h) $(ROOT)/cells/manager/x86hw.h

ifeq ($(filter test fuzz-smoke check%,$(MAKECMDGOALS)),)
ifeq ($(strip $(BUILD_DIR)),)
$(error BUILD_DIR must be specified)
endif
ifeq ($(strip $(BOARD_DIR)),)
$(error BOARD_DIR must be specified)
endif
ifeq ($(strip $(NETCFG)),)
$(error NETCFG must be specified (netcfg.py json))
endif
endif

OBJ := $(BUILD_DIR)/netlog-obj
CC := clang -target x86_64-none-elf
LD := $(ROOT)/tools/ld.lld
CFLAGS := -nostdlib -ffreestanding -fno-pic -fno-stack-protector -O2 -Wall -Wextra -Werror \
          -march=x86-64 -mtune=generic -mno-red-zone \
          -Ifreestanding -I$(ROOT)/cells/manager -I$(BOARD_DIR)/include -I$(OBJ)

.PHONY: all test fuzz-smoke check-iommu4 check-noiommu check check-hello check-wire check-ownerreset check-b1net check-deadman check-dmafault check-msix check-all
all: $(BUILD_DIR)/netlog.elf

$(OBJ)/netlog_cfg.h: $(NETCFG) $(NETKEY) netcfg.py
	@mkdir -p -m 700 $(OBJ)
	umask 077 && python3 -I netcfg.py header $(NETCFG) > $@.tmp && mv $@.tmp $@

$(OBJ)/%.o: %.c $(HDRS) $(OBJ)/netlog_cfg.h Makefile
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/netlog.elf: $(addprefix $(OBJ)/,$(SRCS:.c=.o))
	$(LD) -L$(BOARD_DIR)/lib $^ -lmicrokit -Tmicrokit.ld -o $@

test:
	mkdir -p $(TEST_DIR)
	$(HOSTCC) -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
	    -I. tests/test_netlog.c proto.c sha256.c -o $(TEST_DIR)/test_netlog
	$(TEST_DIR)/test_netlog
	python3 -I tests/test_netcfg.py
	python3 -I tests/test_machine.py

FUZZ_SMOKE_MUTATIONS ?= 300
fuzz-smoke:
	mkdir -p $(TEST_DIR)
	for t in netlog_rx netlog_tx; do \
	    $(HOSTCC) -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
	        -I. fuzz/$$t.c fuzz/replay.c proto.c sha256.c -o $(TEST_DIR)/smoke_$$t && \
	    printf 'fuzz-smoke %-10s ' $$t && $(TEST_DIR)/smoke_$$t -m $(FUZZ_SMOKE_MUTATIONS) fuzz/corpus/$$t || exit 1; \
	done

# ------------------------------------------------------------------ checks in QEMU
ifeq ($(shell uname -s),Linux)
  CHECK_SDK ?= $(ROOT)/vendor/linux-x86_64/cells/sdk/microkit-sdk-2.3.1-cells
else
  CHECK_SDK ?= $(ROOT)/vendor/cells/sdk/microkit-sdk-2.3.1-cells
endif
CHECK_OUT ?= $(ROOT)/build/netlog
NETCHECK_PORT ?= 41100
NETCHECK_TIMEOUT ?= 300
# one QEMU at a time on a shared build machine (if that lock file exists)
QLOCK := $(if $(wildcard $(HOME)/spark-qemu.lock),flock $(HOME)/spark-qemu.lock,)
CHECK = $(QLOCK) python3 -I check.py
CHECK_ARGS = --port $(NETCHECK_PORT) --timeout $(NETCHECK_TIMEOUT)
HELLO = PATH="$(ROOT)/tools:$$PATH" $(MAKE) -s -C $(ROOT)/hello MICROKIT_SDK=$(CHECK_SDK) MICROKIT_BOARD=x86_64_generic LLVM=True SPARK_NET=1
# example addresses (RFC 5737) in a hardware server's layout, on QEMU's PCI layout
HW_ADDRS := SPARK_NET_IP=192.0.2.43 SPARK_NET_PREFIX=26 SPARK_NET_GW=192.0.2.1 SPARK_NET_GW_MAC=02:00:00:00:01:52
# QEMU q35 + SeaBIOS puts the igb's MSI-X table (BAR3) here
QEMU_BAR3 ?= 0xfe640000

check:
	$(MAKE) -s -C $(ROOT)/cells BOARD=x86_64_generic CONFIG=release WASM=1 SPARK_NET=1
	$(CHECK) user $(ROOT)/cells/out/x86_64_generic-release-wasm-net --expect spike $(CHECK_ARGS)

check-hello:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello
	$(CHECK) user $(CHECK_OUT)/hello --expect hello $(CHECK_ARGS)

check-wire:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-wire $(HW_ADDRS)
	$(CHECK) wire $(CHECK_OUT)/hello-wire $(CHECK_ARGS)

# SPARK_FB gives the manager its end-of-run reset (QEMU's VGA memory is at this address with SeaBIOS);
# no page holds and a 2 s final page instead of the hardware's 6 s and 120 s
check-ownerreset:
	$(MAKE) -s -C $(ROOT)/cells BOARD=x86_64_generic CONFIG=release WASM=1 SPARK_NET=1 SPARK_FB=0xfd000000 \
	    SPARK_FB_PAGE_HOLD_MS=0 SPARK_FB_FINAL_HOLD_MS=2000
	$(CHECK) ownerreset $(ROOT)/cells/out/x86_64_generic-release-wasm-fb0xfd000000-net $(CHECK_ARGS)

# the batch's spike with short report pages; its verdict may be FAIL under an emulator's timing, the reset
# path is what is checked here
check-b1net:
	$(MAKE) -s -C $(ROOT)/cells BOARD=x86_64_generic CONFIG=release WASM=1 SPARK_NET=1 SPARK_B1=1 SPARK_FB=0xfd000000 \
	    SPARK_B1_PAGE_HOLD_MS=300 SPARK_B1_FINAL_HOLD_MS=3000
	$(CHECK) b1net $(ROOT)/cells/out/x86_64_generic-release-wasm-fb0xfd000000-b1-net --port $(NETCHECK_PORT) --timeout 900

check-deadman:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-deadman SPARK_NET_DEADMAN_S=8
	$(CHECK) deadman $(CHECK_OUT)/hello-deadman $(CHECK_ARGS)

check-dmafault:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-dmafault $(HW_ADDRS) SPARK_NET_SELFTEST=dma-fault
	$(CHECK) dmafault $(CHECK_OUT)/hello-dmafault $(CHECK_ARGS)

# The IOMMU gate: the same image three times -
#   on a machine without an IOMMU;
#   on a machine with a working one whose firmware also reports a reserved region (RMRR) above 4 GiB: seL4 then
#     drops the IOMMU by itself ("ACPI: RMRR device above 4GiB, disabling IOMMU support") - the case this check
#     exists for. The extra DMAR table is made here: header fields, then one RMRR for device 00:1d.0;
#   on the same machine with the kernel told disable_iommu.
check-noiommu:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-noiommu $(HW_ADDRS) SPARK_NET_DEADMAN_S=12
	NETCHECK_IOMMU=none $(CHECK) noiommu $(CHECK_OUT)/hello-noiommu $(CHECK_ARGS)
	python3 -I -c 'import struct, sys; open(sys.argv[1], "wb").write(struct.pack("<BB10x", 38, 0) + struct.pack("<HHHHQQBBHBBBB", 1, 32, 0, 0, 0x100000000, 0x100000fff, 1, 8, 0, 0, 0, 0x1d, 0))' $(CHECK_OUT)/hello-noiommu/dmar-rmrr-above-4g.bin
	NETCHECK_QEMU_EXTRA="-acpitable sig=DMAR,rev=1,oem_id=SPARK,oem_table_id=RMRR4G,data=$(CHECK_OUT)/hello-noiommu/dmar-rmrr-above-4g.bin" \
	    NETCHECK_KERNEL_SAYS="ACPI: RMRR device above 4GiB, disabling IOMMU support" $(CHECK) noiommu $(CHECK_OUT)/hello-noiommu $(CHECK_ARGS)
	NETCHECK_QEMU_EXTRA="-append disable_iommu" NETCHECK_KERNEL_SAYS="Boot config: disable_iommu = true" \
	    $(CHECK) noiommu $(CHECK_OUT)/hello-noiommu $(CHECK_ARGS)

check-msix:
	$(HELLO) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-msix SPARK_NET_MSIX=$(QEMU_BAR3)
	$(CHECK) msix $(CHECK_OUT)/hello-msix $(CHECK_ARGS)

check-all: test check-hello check-wire check-ownerreset check-b1net check-deadman check-dmafault check-noiommu check-msix check

# 4-level VT-d tables (netlog/iommu4-sdk.sh builds the test-only SDK into build/iommu4)
IOMMU4_SDK := $(ROOT)/build/iommu4/cells/sdk/microkit-sdk-2.3.1-cells
check-iommu4:
	@test -x $(IOMMU4_SDK)/bin/microkit || { echo "run netlog/iommu4-sdk.sh first" >&2; exit 1; }
	$(HELLO) MICROKIT_SDK=$(IOMMU4_SDK) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-iommu4
	NETCHECK_IOMMU=intel-iommu,aw-bits=48 $(CHECK) user $(CHECK_OUT)/hello-iommu4 --expect hello $(CHECK_ARGS)
	@grep -a "IOMMU: Using" $(CHECK_OUT)/hello-iommu4/netcheck-user/serial.log
	@grep -a -q "IOMMU: Using 4 page-table levels" $(CHECK_OUT)/hello-iommu4/netcheck-user/serial.log
	$(HELLO) MICROKIT_SDK=$(IOMMU4_SDK) MICROKIT_CONFIG=debug BUILD_DIR=$(CHECK_OUT)/hello-iommu4-dmafault $(HW_ADDRS) SPARK_NET_SELFTEST=dma-fault
	NETCHECK_IOMMU=intel-iommu,aw-bits=48 $(CHECK) dmafault $(CHECK_OUT)/hello-iommu4-dmafault $(CHECK_ARGS)
