# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Isolation probe (option A: pool of slot PDs). Usage: source ../env.sh && make NSLOTS=4 CONFIG=release
CONFIG ?= release
NSLOTS ?= 4
BOARD  ?= qemu_virt_aarch64
BOARD_DIR := $(MICROKIT_SDK)/board/$(BOARD)/$(CONFIG)
BUILD := ../build/isolation-$(CONFIG)-$(NSLOTS)
CC := clang -target aarch64-none-elf
CFLAGS := -nostdlib -ffreestanding -O2 -Wall -Wno-unused-function -I$(BOARD_DIR)/include -mstrict-align
UART := $(if $(filter debug,$(CONFIG)),nouart,uart)

all: $(BUILD)/loader.img
$(BUILD)/slot.elf: slot.c common.h
	mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -c slot.c -o $(BUILD)/slot.o
	ld.lld -L$(BOARD_DIR)/lib $(BUILD)/slot.o -lmicrokit -Tmicrokit.ld -o $@
$(BUILD)/super.elf: super.c common.h $(BUILD)/slot.elf
	$(CC) $(CFLAGS) -DNSLOTS=$(NSLOTS) -DSLOT_ENTRY=$$(objdump -f $(BUILD)/slot.elf | sed -n 's/^start address:* *//p') -c super.c -o $(BUILD)/super.o
	ld.lld -L$(BOARD_DIR)/lib $(BUILD)/super.o -lmicrokit -Tmicrokit.ld -o $@
$(BUILD)/loader.img: $(BUILD)/super.elf $(BUILD)/slot.elf gen_system.py
	python3 -I gen_system.py $(NSLOTS) $(UART) > $(BUILD)/isolation.system
	cd $(BUILD) && $(MICROKIT_SDK)/bin/microkit isolation.system --search-path . --board $(BOARD) --config $(CONFIG) -o loader.img -r report.txt
run: all
	../scripts/run-qemu.sh $(BUILD)/loader.img 60 "isolation probe done"
