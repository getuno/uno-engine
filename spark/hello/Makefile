#
# Copyright 2021, Breakaway Consulting Pty. Ltd.
#
# SPDX-License-Identifier: BSD-2-Clause
#
ifeq ($(strip $(BUILD_DIR)),)
$(error BUILD_DIR must be specified)
endif

ifeq ($(strip $(MICROKIT_SDK)),)
$(error MICROKIT_SDK must be specified)
endif

ifeq ($(strip $(MICROKIT_BOARD)),)
$(error MICROKIT_BOARD must be specified)
endif

ifeq ($(strip $(MICROKIT_CONFIG)),)
$(error MICROKIT_CONFIG must be specified)
endif

BOARD_DIR := $(MICROKIT_SDK)/board/$(MICROKIT_BOARD)/$(MICROKIT_CONFIG)

# Uno Spark, x86_64 only: I/O port of the console 16550 the hello PD owns (0x3f8 = COM1, 0x2f8 = COM2);
# SPARK_FB=<phys>: also draw on the framebuffer there (cells/manager/fbcon.h, as in cells/Makefile)
SPARK_COM_PORT ?= 0x3f8
SPARK_FB ?=
SPARK_FB_W ?= 1024
SPARK_FB_H ?= 768
SPARK_FB_STRIDE ?= 4096
SPARK_FB_BPP ?= 32
SPARK_VARIANT ?= hello
# SPARK_NET=1 (x86_64): add the netlog PD - the same text also goes to the console over UDP, hello then
# prints netlog's status lines and waits to be reset over the network (netlog/netlog.mk, netlog/client.py)
SPARK_NET ?= 0
HW_OPTS := $(SPARK_COM_PORT) $(SPARK_FB) $(SPARK_FB_W)x$(SPARK_FB_H)x$(SPARK_FB_BPP)/$(SPARK_FB_STRIDE) $(SPARK_VARIANT) net=$(SPARK_NET)

ARCH := ${shell grep 'CONFIG_SEL4_ARCH  ' $(BOARD_DIR)/include/kernel/gen_config.h | cut -d' ' -f4}

ifeq ($(ARCH),aarch64)
  TARGET_TRIPLE := aarch64-none-elf
  CFLAGS_ARCH := -mstrict-align
else ifeq ($(ARCH),riscv64)
  TARGET_TRIPLE := riscv64-unknown-elf
  CFLAGS_ARCH := -march=rv64imafdc_zicsr_zifencei -mabi=lp64d
else ifeq ($(ARCH),x86_64)
	TARGET_TRIPLE := x86_64-linux-gnu
	CFLAGS_ARCH := -march=x86-64 -mtune=generic -DSPARK_COM_PORT=$(SPARK_COM_PORT) -I$(CURDIR)/../cells/manager
  ifneq ($(SPARK_FB),)
	CFLAGS_ARCH += -DSPARK_FB=$(SPARK_FB) -DSPARK_FB_W=$(SPARK_FB_W) -DSPARK_FB_H=$(SPARK_FB_H) \
	               -DSPARK_FB_STRIDE=$(SPARK_FB_STRIDE) -DSPARK_FB_BPP=$(SPARK_FB_BPP) '-DSPARK_VARIANT="$(SPARK_VARIANT)"'
	FB_ARG := fb=$(SPARK_FB),$(shell echo $$(( $(SPARK_FB_STRIDE) * $(SPARK_FB_H) )))
  endif
  ifeq ($(SPARK_NET),1)
	CFLAGS_ARCH += -DSPARK_NET=1 -I$(CURDIR)/../netlog
	NET_BUILD := $(BUILD_DIR)
	NET_ARG = net=$(NET_CFG)
  endif
else
$(error Unsupported ARCH)
endif

ifeq ($(strip $(LLVM)),True)
  CC := clang -target $(TARGET_TRIPLE)
  AS := clang -target $(TARGET_TRIPLE)
  LD := ld.lld
else
  CC := $(TARGET_TRIPLE)-gcc
  LD := $(TARGET_TRIPLE)-ld
  AS := $(TARGET_TRIPLE)-as
endif

MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit

HELLO_OBJS := hello.o

IMAGES := hello.elf
ifeq ($(SPARK_NET),1)
  ifneq ($(ARCH),x86_64)
    $(error SPARK_NET is x86_64-only)
  endif
  IMAGES += netlog.elf
endif
CFLAGS := -nostdlib -ffreestanding -g -O3 -Wall  -Wno-unused-function -Werror -I$(BOARD_DIR)/include $(CFLAGS_ARCH)
LDFLAGS := -L$(BOARD_DIR)/lib
LIBS := -lmicrokit -Tmicrokit.ld

IMAGE_FILE = $(BUILD_DIR)/loader.img
REPORT_FILE = $(BUILD_DIR)/report.txt

ifeq ($(ARCH),x86_64)
  SYSTEM_FILE := $(BUILD_DIR)/hello.system
else
  SYSTEM_FILE := hello.system
endif

all: $(IMAGE_FILE)

ifeq ($(SPARK_NET),1)
include ../netlog/netlog.mk
$(BUILD_DIR)/hello.system: $(NET_CFG) ../netlog/netcfg.py
endif

# The options are not part of any file name: record them, a change rebuilds what uses them.
$(BUILD_DIR)/com-port: FORCE
	@mkdir -p $(BUILD_DIR)
	@echo '$(HW_OPTS)' | cmp -s - $@ || echo '$(HW_OPTS)' > $@

$(BUILD_DIR)/hello.system: gen_system.py $(BUILD_DIR)/com-port
	python3 -I gen_system.py $(SPARK_COM_PORT) $(FB_ARG) $(NET_ARG) > $@

$(BUILD_DIR)/%.o: %.c Makefile $(BUILD_DIR)/com-port $(wildcard $(CURDIR)/../cells/manager/*.h) $(CURDIR)/../netlog/logring.h
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/hello.elf: $(addprefix $(BUILD_DIR)/, $(HELLO_OBJS))
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(IMAGE_FILE) $(REPORT_FILE): $(addprefix $(BUILD_DIR)/, $(IMAGES)) $(SYSTEM_FILE)
	$(MICROKIT_TOOL) $(SYSTEM_FILE) --search-path $(BUILD_DIR) --viper-output ${BUILD_DIR}/viper --board $(MICROKIT_BOARD) --config $(MICROKIT_CONFIG) -o $(IMAGE_FILE) -r $(REPORT_FILE)

.PHONY: all FORCE
FORCE:
