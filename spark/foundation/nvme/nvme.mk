# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Foundation NVMe stand: build rules, copied into the build directory by ../Makefile and run from there
# (the sDDF way: examples/blk/blk.mk of the pinned sDDF is the model). Variables from ../Makefile:
#   MICROKIT_SDK, MICROKIT_CONFIG, SDDF (the patched copy of the pinned tree), BUILD_DIR, FND_TOP,
#   PYTHON (with sdfgen), FND_PARTITION, FND_PARTITION_NAME, FND_NVME_BDF, FND_NVME_BAR0, FND_NVME_IRQ_PIN, FND_META_ARGS
#
ifeq ($(strip $(MICROKIT_SDK)),)
$(error MICROKIT_SDK must be specified)
endif
ifeq ($(strip $(SDDF)),)
$(error SDDF must be specified)
endif
ifeq ($(strip $(FND_TOP)),)
$(error FND_TOP must be specified)
endif
ifeq ($(strip $(TOOLCHAIN)),)
	TOOLCHAIN := clang
endif

MICROKIT_CONFIG ?= debug
MICROKIT_BOARD := x86_64_generic
NVME := 1
export NVME
BLK_DRIV_DIR := nvme

IMAGE_FILE := loader.img
REPORT_FILE := report.txt
SYSTEM_FILE := fnd_nvme.system

SUPPORTED_BOARDS := x86_64_generic
TOP := ${FND_TOP}
SDDF_CUSTOM_LIBC := 1

include ${SDDF}/tools/make/board/common.mk

FND_STORAGE ?= 0
ifeq ($(FND_STORAGE),0)
IMAGES := blk_driver.elf client.elf blk_virt.elf serial_virt_tx.elf serial_driver.elf timer_driver.elf
else
# the Storage PD (Rust, crates/uno-storage-pd-microkit) and the Guardian side instead of client.c:
# FND_GUARDIAN=c — the C test PD; FND_GUARDIAN=rust — the Rust Guardian PD (crates/uno-guardian-pd)
FND_GUARDIAN ?= c
ifeq ($(FND_GUARDIAN),rust)
GUARDIAN_ELF := guardian.elf
else
GUARDIAN_ELF := fnd_guardian_test.elf
endif
IMAGES := blk_driver.elf storage.elf $(GUARDIAN_ELF) blk_virt.elf serial_virt_tx.elf serial_driver.elf timer_driver.elf
endif
FND_COM ?= 0x3f8
FND_DEADMAN ?= 0
CFLAGS += -Wall -Wno-unused-function -Werror -Wno-unused-command-line-argument \
	  -I$(SDDF)/include \
	  -I$(SDDF)/include/microkit \
	  -I$(TOP) \
	  -DIOPORT_BASE=$(FND_COM)
ifneq ($(FND_DEADMAN),0)
IMAGES += fnd_watchdog.elf
endif

LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := --start-group -lmicrokit -Tmicrokit.ld libsddf_util_debug.a --end-group

METAPROGRAM := $(TOP)/meta.py
BLK_DRIVER := $(SDDF)/drivers/blk/${BLK_DRIV_DIR}
SERIAL_DRIVER := $(SDDF)/drivers/serial/${UART_DRIV_DIR}

all: $(IMAGE_FILE)

include ${SDDF}/drivers/blk/${BLK_DRIV_DIR}/blk_driver.mk
include ${SDDF}/drivers/serial/${UART_DRIV_DIR}/serial_driver.mk
include ${SDDF}/drivers/timer/${TIMER_DRIV_DIR}/timer_driver.mk
export BLK_NEED_TIMER := 1
include ${SDDF}/util/util.mk
include ${SDDF}/blk/components/blk_components.mk
include ${SDDF}/serial/components/serial_components.mk

${IMAGES}: libsddf_util_debug.a

client.o: ${TOP}/client.c $(FND_PARAMS_STAMP)
	$(CC) -c $(CFLAGS) $(FND_CLIENT_CFLAGS) -I. $< -o client.o
client.elf: client.o libsddf_util.a
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@
fnd_watchdog.o: ${TOP}/fnd_watchdog.c $(FND_PARAMS_STAMP)
	$(CC) -c $(CFLAGS) -DFND_DEADMAN_S=$(FND_DEADMAN) -I. $< -o fnd_watchdog.o
fnd_watchdog.elf: fnd_watchdog.o libsddf_util.a
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# The Storage PD: the Rust static library (built by cargo for x86_64-unknown-none, release) + the C shim with the
# two inline Microkit calls, linked with libmicrokit through the engine's PD linker script (Rust's .rodata.* etc.).
FND_ROOT := $(abspath $(TOP)/../..)
FND_CARGO_TARGET_DIR ?= $(FND_ROOT)/target
STORAGE_LIB := $(FND_CARGO_TARGET_DIR)/x86_64-unknown-none/release/libuno_storage_pd_microkit.a
fnd_storage_shim.o: ${TOP}/fnd_storage_shim.c
	$(CC) -c $(CFLAGS) $< -o $@
# cargo and the link in one recipe, always run: a separate phony prerequisite once let the link go
# with the previous library under a parallel make (storage.elf without the new config section).
.PHONY: FORCE
FORCE:
storage.elf: fnd_storage_shim.o FORCE
	cd $(FND_ROOT) && CARGO_TARGET_DIR=$(FND_CARGO_TARGET_DIR) cargo build --release -p uno-storage-pd-microkit --target x86_64-unknown-none $(if $(CARGO_BUILD_JOBS),-j $(CARGO_BUILD_JOBS),)
	$(LD) --gc-sections -L$(BOARD_DIR)/lib -T $(FND_ROOT)/pd/spark.ld fnd_storage_shim.o $(STORAGE_LIB) -lmicrokit -o $@
GUARDIAN_LIB := $(FND_CARGO_TARGET_DIR)/x86_64-unknown-none/release/libuno_guardian_pd.a
FND_GUARD_COMMITS ?= 50
FND_GUARD_ROWS ?= 4
FND_GUARD_HEAP_MIB ?= 64
FND_STORAGE_HEAP_MIB ?= 64
guardian.elf: fnd_storage_shim.o FORCE
	cd $(FND_ROOT) && CARGO_TARGET_DIR=$(FND_CARGO_TARGET_DIR) FND_GUARD_COMMITS=$(FND_GUARD_COMMITS) FND_GUARD_ROWS=$(FND_GUARD_ROWS) cargo build --release -p uno-guardian-pd --target x86_64-unknown-none $(if $(CARGO_BUILD_JOBS),-j $(CARGO_BUILD_JOBS),)
	$(LD) --gc-sections -L$(BOARD_DIR)/lib -T $(FND_ROOT)/pd/spark.ld fnd_storage_shim.o $(GUARDIAN_LIB) -lmicrokit -o $@
fnd_guardian_test.o: ${TOP}/fnd_guardian_test.c $(FND_PARAMS_STAMP)
	$(CC) -c $(CFLAGS) $(FND_CLIENT_CFLAGS) $< -o $@
fnd_guardian_test.elf: fnd_guardian_test.o libsddf_util.a
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# The system file and the config sections depend on the parameters, not only on the files (sDDF's CFLAGS trick)
FND_PARAMS_STAMP := .fnd_params-$(shell echo -- $(FND_CLIENT_CFLAGS) $(FND_COM) $(FND_DEADMAN) $(FND_STORAGE) $(FND_GUARDIAN) $(FND_GUARD_COMMITS) $(FND_GUARD_ROWS) $(FND_GUARD_HEAP_MIB) $(FND_STORAGE_HEAP_MIB) $(FND_STORAGE_ARGS) $(FND_PARTITION) $(FND_PARTITION_NAME) $(FND_NVME_BDF) $(FND_NVME_BAR0) $(FND_NVME_IRQ_PIN) $(FND_META_ARGS) $(MICROKIT_SDK) $(MICROKIT_CONFIG) | shasum | cut -c1-16)
$(FND_PARAMS_STAMP):
	-rm -f .fnd_params-*
	touch $@

$(SYSTEM_FILE): $(METAPROGRAM) $(IMAGES) $(FND_PARAMS_STAMP)
	$(PYTHON) $(METAPROGRAM) --sddf $(SDDF) --output . --sdf $(SYSTEM_FILE) --partition $(FND_PARTITION) --partition-name '$(FND_PARTITION_NAME)' \
	    --bdf $(FND_NVME_BDF) --bar0 $(FND_NVME_BAR0) --irq-pin $(FND_NVME_IRQ_PIN) --com $(FND_COM) \
	    --deadman $(FND_DEADMAN) $(if $(filter 0,$(FND_STORAGE)),,--storage --guardian $(FND_GUARDIAN) --guardian-heap-mib $(FND_GUARD_HEAP_MIB) --storage-heap-mib $(FND_STORAGE_HEAP_MIB) $(FND_STORAGE_ARGS)) $(FND_META_ARGS)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_blk_driver.data blk_driver.elf
	$(OBJCOPY) --update-section .device_resources=blk_driver_device_resources.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_driver_config=blk_driver.data blk_driver.elf
	$(OBJCOPY) --update-section .fnd_nvme_config=fnd_nvme_config.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_virt_config=blk_virt.data blk_virt.elf
	$(OBJCOPY) --update-section .fnd_virt_config=fnd_virt_config.data blk_virt.elf
ifeq ($(FND_STORAGE),0)
	$(OBJCOPY) --update-section .blk_client_config=blk_client_client.data client.elf
else
	$(OBJCOPY) --update-section .blk_client_config=blk_client_storage.data storage.elf
	$(OBJCOPY) --update-section .fnd_storage_config=fnd_storage_config.data storage.elf
	$(if $(filter rust,$(FND_GUARDIAN)),,$(OBJCOPY) --update-section .serial_client_config=serial_client_guardian.data fnd_guardian_test.elf)
endif
	$(OBJCOPY) --update-section .device_resources=serial_driver_device_resources.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_driver_config=serial_driver_config.data serial_driver.elf
	$(OBJCOPY) --update-section .serial_virt_tx_config=serial_virt_tx.data serial_virt_tx.elf
ifeq ($(FND_STORAGE),0)
	$(OBJCOPY) --update-section .serial_client_config=serial_client_client.data client.elf
endif
ifneq ($(FND_DEADMAN),0)
	$(OBJCOPY) --update-section .timer_client_config=timer_client_fnd_watchdog.data fnd_watchdog.elf
	$(OBJCOPY) --update-section .serial_client_config=serial_client_fnd_watchdog.data fnd_watchdog.elf
endif
	touch $@

# The cell-system fragment (docs/DATA_LINK.md §5.2; cell-system/Makefile SPARK_STORAGE=1 calls ../Makefile `fragment`,
# which comes here with FRAG_OUT): the blk subsystem and the Storage PD, their config sections written as above,
# and meta.py --fragment's fragment.xml for gen_system.py blk=DIR - copied into FRAG_OUT. No serial PDs, no client.
FRAG_IMAGES := blk_driver.elf blk_virt.elf timer_driver.elf storage.elf
FND_IOMMU_STATUS_MR ?= nl_iommu
FND_PADDR_TOP ?= 0x70000000
.PHONY: fragment
fragment: $(FRAG_IMAGES) $(FND_PARAMS_STAMP)
	@test -n "$(FRAG_OUT)" || { echo "fragment: FRAG_OUT must be set" >&2; exit 2; }
	$(PYTHON) $(METAPROGRAM) --fragment --sddf $(SDDF) --output . --sdf fragment.system --partition $(FND_PARTITION) --partition-name '$(FND_PARTITION_NAME)' \
	    --bdf $(FND_NVME_BDF) --bar0 $(FND_NVME_BAR0) --irq-pin $(FND_NVME_IRQ_PIN) \
	    --storage-heap-mib $(FND_STORAGE_HEAP_MIB) $(FND_STORAGE_ARGS) $(FND_META_ARGS) \
	    --iommu-status-mr $(FND_IOMMU_STATUS_MR) --paddr-top $(FND_PADDR_TOP)
	$(OBJCOPY) --update-section .device_resources=timer_driver_device_resources.data timer_driver.elf
	$(OBJCOPY) --update-section .timer_client_config=timer_client_blk_driver.data blk_driver.elf
	$(OBJCOPY) --update-section .device_resources=blk_driver_device_resources.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_driver_config=blk_driver.data blk_driver.elf
	$(OBJCOPY) --update-section .fnd_nvme_config=fnd_nvme_config.data blk_driver.elf
	$(OBJCOPY) --update-section .blk_virt_config=blk_virt.data blk_virt.elf
	$(OBJCOPY) --update-section .fnd_virt_config=fnd_virt_config.data blk_virt.elf
	$(OBJCOPY) --update-section .blk_client_config=blk_client_storage.data storage.elf
	$(OBJCOPY) --update-section .fnd_storage_config=fnd_storage_config.data storage.elf
	mkdir -p $(FRAG_OUT)
	cp $(FRAG_IMAGES) fragment.xml fragment.system $(FRAG_OUT)/

$(IMAGE_FILE) $(REPORT_FILE): $(IMAGES) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --board $(MICROKIT_BOARD) --config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

clean::
	rm -f client.o
clobber:: clean
	rm -f client.elf ${IMAGE_FILE} ${REPORT_FILE}
